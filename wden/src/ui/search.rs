use std::cmp::Reverse;

use nucleo_matcher::{
    Config, Matcher, Utf32Str,
    pattern::{Atom, AtomKind, CaseMatching, Normalization},
};
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};
use simsearch::{Index, Options};

use crate::bitwarden::{self, api::CipherData};

use super::data::{StatefulUserData, Unlocked};

pub struct SearchEntry {
    id: String,
    // Normalized (NFC, lower case) search fields
    fields: Vec<String>,
    searchable: String,
}

impl SearchEntry {
    pub fn new(id: String, name: String, uri: Option<String>, username: Option<String>) -> Self {
        let searchable = if uri.is_some() || username.is_some() {
            format!(
                "{name} {} {}",
                username.as_deref().unwrap_or_default(),
                uri.as_deref().unwrap_or_default()
            )
        } else {
            // Others: just name
            name.clone()
        };
        let fields = [Some(name), uri, username]
            .into_iter()
            .flatten()
            .map(|f| {
                let normalized = f.to_lowercase();
                // TODO NFC
                normalized
            })
            .collect();
        Self {
            id,
            fields,
            searchable,
        }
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
            if score.is_some() {
                bounded |= bounded_match(f, query_token)
            }
        }

        best.map(|b| (b, bounded))
    }
}

impl AsRef<str> for SearchEntry {
    fn as_ref(&self) -> &str {
        &self.searchable
    }
}

pub struct SearchIndex {
    entries: Vec<SearchEntry>,
    matcher: Matcher,
}

pub fn search_items_nucleo(
    query: &str,
    index: &mut SearchIndex,
) -> Option<Vec<(String, u32, u32)>> {
    let query = query.trim();
    if query.is_empty() {
        return None;
    }

    let atoms: Vec<_> = query
        .split_ascii_whitespace()
        .map(|qt| {
            let atom = Atom::new(
                qt,
                CaseMatching::Ignore,
                Normalization::Smart,
                AtomKind::Fuzzy,
                false,
            );
            let qt_normalized = qt.to_string(); // TODO
            (atom, qt_normalized)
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

    Some(
        res.into_iter()
            .map(|(e, bs, fs)| (e.id.clone(), bs, fs))
            .collect(),
    )
}

pub fn search_items(term: &str, simsearch: &Index<String>) -> Option<Vec<String>> {
    search_items_simsearch(term, simsearch)
}

pub fn search_items_simsearch(term: &str, simsearch: &Index<String>) -> Option<Vec<String>> {
    if term.is_empty() {
        return None;
    }

    Some(
        simsearch
            .search(term)
            .into_iter()
            .map(|hit| hit.id)
            .collect(),
    )
}

pub fn get_search_index(ud: &StatefulUserData<Unlocked>) -> (Index<String>, SearchIndex) {
    let search_entries = get_search_entries(ud).unwrap_or_default();
    new_search_index(search_entries)
}

pub fn new_search_index(entries: Vec<SearchEntry>) -> (Index<String>, SearchIndex) {
    let mut ss = Index::with_options(Options::new().limit(30).separators(['@', '/', '\\', '.']));
    for e in &entries {
        // SimSearch will still tokenize (split) each of the tokens
        // that are passed here. Passing them this way just avoids
        // concatenating them into a string.
        ss.insert(e.id.clone(), &e.searchable);
    }
    let matcher = Matcher::new(Config::DEFAULT);
    (ss, SearchIndex { entries, matcher })
}

fn get_search_entries(ud: &StatefulUserData<'_, Unlocked>) -> Option<Vec<SearchEntry>> {
    let vd = ud.vault_data();
    let org_keys = ud.get_org_keys_for_vault();
    let user_keys = ud.decrypt_keys()?;

    let res = vd
        .par_iter()
        .filter_map(|(k, v)| {
            // Get appropriate keys for this item
            let item_keys =
                bitwarden::keys::resolve_item_keys(v, (&user_keys).into(), |oid, _uk| {
                    org_keys.get(oid).map(|k| k.into())
                })?;

            // All items: name
            let name = v.name.decrypt_to_string(&item_keys);
            // Login items: url and username
            let (username, uri) = if let CipherData::Login(l) = &v.data {
                let username = l.username.decrypt_to_string(&item_keys);
                let uri = l.uri.decrypt_to_string(&item_keys);
                (Some(username), Some(uri))
            } else {
                // Others: just name
                (None, None)
            };

            Some(SearchEntry::new(k.clone(), name, uri, username))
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
