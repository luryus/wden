use std::{collections::HashMap, fmt::Display, time::Instant};

use clap::Parser;
use cursive::{
    Cursive, CursiveExt, With, view::{Nameable, Resizable}, views::{BoxedView, Dialog, EditView, LinearLayout, ListView, Panel, TextView},
};
use serde::Deserialize;
use simsearch::Index;
use tabled::grid::records::vec_records::Cell;
use wden::ui::{panic_handler, search::SearchIndex};

#[derive(Parser)]
struct Opts {
    #[arg()]
    entries_json: String,
}

#[derive(Debug, Deserialize, Clone)]
struct Entry {
    id: String,
    name: String,
    url: Option<String>,
    username: Option<String>,
}
impl Display for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.name,
            self.url.as_deref().unwrap_or_default(),
            self.username.as_deref().unwrap_or_default()
        )
    }
}

struct UserData {
    entry_map: HashMap<String, Entry>,
    simsearch: Index<String>,
    search_index: SearchIndex,
}

fn main() -> std::io::Result<()> {
    let args = Opts::parse();

    let entry_file = std::fs::File::open(args.entries_json)?;
    let entries: Vec<Entry> = serde_json::from_reader(entry_file)?;

    // Create user data so that we can use the same search helpers
    let entry_map: HashMap<_, _> = entries.iter().map(|e| (e.id.clone(), e.clone())).collect();
    let search_entries = entries
        .iter()
        .map(|e| {
            wden::ui::search::SearchEntry::new(
                e.id.clone(),
                e.name.clone(),
                e.url.clone(),
                e.username.clone(),
            )
        })
        .collect();

    let (simsearch, mut idx) = wden::ui::search::new_search_index(search_entries);

    let user_data = UserData {
        entry_map,
        simsearch,
        search_index: idx,
    };

    let _panic_handler = panic_handler::PanicHandler::new();
    let mut cursive = Cursive::default();
    cursive.set_user_data(user_data);

    let edit = EditView::default().on_edit(|siv, text, cursor| {
        let (ss_list, nuc_list, status) = siv
            .with_user_data(|ud: &mut UserData| {
                let ss_start = Instant::now();
                let ss_results = wden::ui::search::search_items_simsearch(text, &ud.simsearch);
                let ss_dur = ss_start.elapsed();

                let nuc_start = Instant::now();
                let nuc_results = wden::ui::search::search_items_nucleo(text, &mut ud.search_index);
                let nuc_dur = nuc_start.elapsed();

                let status = format!("Simsearch: {:.2} ms, nucleo: {:.2} ms",
                    (ss_dur.as_micros() as f32) / 1000f32, (nuc_dur.as_micros() as f32) / 1000f32);

                let ss_list = ss_results.map(|res| {
                    res.into_iter()
                        .map(|k| (k.clone(), ud.entry_map.get(&k).unwrap().to_string()))
                        .collect::<Vec<_>>()
                });
                let nuc_list = nuc_results.map(|res| {
                    res.into_iter()
                        .map(|(k, bs, fs)| (k.clone(), format!("bs {} fs {}: {}", bs, fs, ud.entry_map.get(&k).unwrap())))
                        .collect::<Vec<_>>()
                });
                (ss_list, nuc_list, status)
            })
            .unwrap();

        if let Some(mut l) = siv.find_name::<ListView>("simsearch_res") {
            l.clear();
            if let Some(res) = ss_list {
                for (k, t) in res {
                    l.add_child(k, TextView::new(t));
                }
            }
        }
        if let Some(mut l) = siv.find_name::<ListView>("nucleo_res") {
            l.clear();
            if let Some(res) = nuc_list {
                for (k, t) in res {
                    l.add_child(k, TextView::new(t));
                }
            }
        }

        if let Some(mut l) = siv.find_name::<TextView>("status") {
            l.set_content(status);
        }
    });

    let simsearch_results = ListView::new();
    let nucleo_results = ListView::new();
    let search_lists = LinearLayout::horizontal()
        .child(Panel::new(simsearch_results.with_name("simsearch_res")).title("Simsearch").full_width())
        .weight(1)
        .child(Panel::new(nucleo_results.with_name("nucleo_res")).title("Nucleo").full_width())
        .weight(1);

    let ll = LinearLayout::vertical()
        .child(edit.with_name("edit").full_width())
        .child(search_lists.full_width()).weight(1)
        .child(TextView::new("").with_name("status").full_width())
        .full_width();

    cursive.add_layer(Dialog::around(ll).title("Search test"));

    cursive.run();

    Ok(())
}
