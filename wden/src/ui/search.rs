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
    // Normalized (NFC, lower case) search fields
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
            if score.is_some() {
                bounded |= bounded_match(f, query_token)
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
            let qt_normalized = normalize(qt);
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
            .map(|(e, _, _)| e.id.clone())
            .collect(),
    )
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
    // TODO: NFC
    s.to_lowercase()
}