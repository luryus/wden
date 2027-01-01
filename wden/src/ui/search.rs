use std::cmp::Reverse;

use nucleo_matcher::{
    Config, Matcher, Utf32Str,
    pattern::{Atom, AtomKind, CaseMatching, Normalization},
};
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};

use crate::bitwarden::{self, api::CipherData};

use super::data::{StatefulUserData, Unlocked};

pub struct SearchEntry {
    id: String,
    // Normalized (NFKC, simple case folded) search fields
    fields: Vec<String>,
}

impl SearchEntry {
    pub fn new(id: String, mut fields: Vec<String>) -> Self {
        for f in fields.iter_mut() {
            let normalized = normalize(f);
            *f = normalized;
        }

        Self { id, fields }
    }

    fn score_atom(
        &self,
        atom: &Atom,
        query_token: &str,
        matcher: &mut Matcher,
        buf: &mut Vec<char>,
    ) -> Option<(u16, bool)> {
        let mut best = None;
        let mut bounded = false;

        for f in &self.fields {
            let s = Utf32Str::new(f, buf);
            let score = atom.score(s, matcher);
            best = best.max(score);
            if score.is_some() && !bounded {
                bounded = bounded_match(f, query_token)
            }
        }

        best.map(|b| (b, bounded))
    }
}

pub struct SearchIndex {
    entries: Vec<SearchEntry>,
    matcher: Matcher,
}

pub fn search_items(query: &str, index: &mut SearchIndex) -> Option<Vec<String>> {
    let query = query.trim();
    if query.is_empty() {
        return None;
    }
    let query = normalize(query);

    let atoms: Vec<_> = query
        .split_ascii_whitespace()
        .map(|qt| {
            let atom = Atom::new(
                qt,
                CaseMatching::Respect,
                Normalization::Smart,
                AtomKind::Fuzzy,
                false,
            );
            (atom, qt)
        })
        .collect();

    let mut buf = Vec::with_capacity(32);
    let mut res: Vec<_> = index
        .entries
        .iter()
        .filter_map(|e| {
            let mut fuzzy_score = 0u32;
            let mut bounded_score = 0u32;

            for (atom, qt) in &atoms {
                // Early exit if atom does not match; we want AND semantics == every one of query atoms must match somehow
                let (score, bounded_match) =
                    e.score_atom(atom, qt, &mut index.matcher, &mut buf)?;

                fuzzy_score += score as u32;
                bounded_score += bounded_match as u32;
            }

            Some((e, bounded_score, fuzzy_score))
        })
        .collect();
    res.sort_by_cached_key(|(_, bs, fs)| Reverse((*bs, *fs)));
    res.truncate(30);

    Some(res.into_iter().map(|(e, _, _)| e.id.clone()).collect())
}

pub fn get_search_index(ud: &StatefulUserData<Unlocked>) -> SearchIndex {
    let search_entries = get_search_entries(ud).unwrap_or_default();
    new_search_index(search_entries)
}

pub fn new_search_index(entries: Vec<SearchEntry>) -> SearchIndex {
    let matcher = Matcher::new(Config::DEFAULT);
    SearchIndex { entries, matcher }
}

fn get_search_entries(ud: &StatefulUserData<'_, Unlocked>) -> Option<Vec<SearchEntry>> {
    let vd = ud.vault_data();
    let user_keys = ud.decrypt_keys()?;
    let org_key_cache = ud.get_org_key_cache_for_vault(&user_keys);
    let resolve_org_keys = ud.organization_key_resolver(&org_key_cache);

    let res = vd
        .par_iter()
        .filter_map(|(k, v)| {
            // Get appropriate keys for this item
            let item_keys =
                bitwarden::keys::resolve_item_keys(v, (&user_keys).into(), &resolve_org_keys)?;

            // All items: name
            let mut fields = vec![v.name.decrypt_to_string(&item_keys)];
            // Login items: url and username
            if let CipherData::Login(l) = &v.data {
                let username = l.username.decrypt_to_string(&item_keys);
                let uri = l.uri.decrypt_to_string(&item_keys);
                fields.push(username);
                fields.push(uri);
            }

            Some(SearchEntry::new(k.clone(), fields))
        })
        .collect();

    Some(res)
}

fn bounded_match(text: &str, qt: &str) -> bool {
    text.char_indices().any(|(i, _)| {
        // Prefix matches
        text[i..].starts_with(qt)
        // Previous character is not alphanumeric (is whitespace or other boundary character)
          && text[..i].chars().next_back().is_none_or(|c| !c.is_alphanumeric())
          // Subsequent character is not alphanumeric (is whitespace or other boundary character)
          && text[(i + qt.len())..].chars().next().is_none_or(|c| !c.is_alphanumeric())
    })
}

fn normalize(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;

    // Fast path: most often we're dealing with ascii
    if s.is_ascii() {
        return s.to_ascii_lowercase();
    }

    s.nfkc()
        // Proper unicode case folding would require another crate.
        // Nucleo ships a simple case folding function, let's use that.
        // This is not perfect, the classic example is Turkish I with dot on top;
        // but should be enough for most cases (pun intended).
        .map(nucleo_matcher::chars::to_lower_case)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{SearchEntry, new_search_index, search_items};

    fn entry(id: &str, fields: &[&str]) -> SearchEntry {
        SearchEntry::new(
            id.to_owned(),
            fields.iter().map(|s| s.to_string()).collect(),
        )
    }

    #[test]
    fn matches_unicode_names() {
        for (name, query) in [
            ("İstanbul", "İstanbul"),
            ("ΟΣ", "ος"),
            ("Ｇｏｏｇｌｅ", "google"),
            ("google", "Ｇｏｏｇｌｅ"),
            ("café", "cafe\u{301}"),
            ("café", "cafe"),
        ] {
            let mut index = new_search_index(vec![entry("match", &[name])]);
            assert_eq!(
                search_items(query, &mut index).unwrap(),
                ["match"],
                "name: {name:?}, query: {query:?}"
            );
        }
    }

    #[test]
    fn requires_all_tokens_but_allows_matches_across_fields() {
        let mut index = new_search_index(vec![
            entry("both", &["GitHub", "alice"]),
            entry("name", &["GitHub", "bob"]),
            entry("username", &["Mail", "alice"]),
        ]);
        assert_eq!(search_items("  ALICE  ghb ", &mut index).unwrap(), ["both"]);
    }

    #[test]
    fn ranks_whole_words_above_partial_matches_even_in_other_fields() {
        let mut index = new_search_index(vec![
            entry("partial", &["cats"]),
            entry("bounded", &["my CAT", "cats"]),
        ]);
        assert_eq!(
            search_items("cat", &mut index).unwrap(),
            ["bounded", "partial"]
        );
    }

    #[test]
    fn distinguishes_blank_query_from_no_matches() {
        let mut index = new_search_index(vec![entry("one", &["GitHub"])]);
        assert_eq!(search_items(" \t ", &mut index), None);
        assert_eq!(search_items("xyz", &mut index), Some(vec![]));
    }
}
