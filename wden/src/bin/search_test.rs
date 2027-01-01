use std::{collections::HashMap, fmt::Display, time::Instant};

use clap::Parser;
use cursive::{
    Cursive, CursiveExt,
    view::{Nameable, Resizable},
    views::{Dialog, EditView, LinearLayout, ListView, Panel, TextView},
};
use serde::Deserialize;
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
            let fields = [Some(e.name.clone()), e.url.clone(), e.username.clone()]
                .into_iter()
                .flatten()
                .collect();
            wden::ui::search::SearchEntry::new(e.id.clone(), fields)
        })
        .collect();

    let idx = wden::ui::search::new_search_index(search_entries);

    let user_data = UserData {
        entry_map,
        search_index: idx,
    };

    let _panic_handler = panic_handler::PanicHandler::new();
    let mut cursive = Cursive::default();
    cursive.set_user_data(user_data);

    let edit = EditView::default().on_edit(|siv, text, _cursor| {
        let (nuc_list, status) = siv
            .with_user_data(|ud: &mut UserData| {
                let nuc_start = Instant::now();
                let nuc_results = wden::ui::search::search_items(text, &mut ud.search_index);
                let nuc_dur = nuc_start.elapsed();

                let status = format!("nucleo: {:.2} ms", (nuc_dur.as_micros() as f32) / 1000f32);

                let nuc_list = nuc_results.map(|res| {
                    res.into_iter()
                        .map(|k| (k.clone(), format!("{}", ud.entry_map.get(&k).unwrap())))
                        .collect::<Vec<_>>()
                });
                (nuc_list, status)
            })
            .unwrap();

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

    let search_list = Panel::new(ListView::new().with_name("nucleo_res"))
        .title("Nucleo")
        .full_width();

    let ll = LinearLayout::vertical()
        .child(edit.with_name("edit").full_width())
        .child(search_list.full_width())
        .weight(1)
        .child(TextView::new("").with_name("status").full_width())
        .full_width();

    cursive.add_layer(Dialog::around(ll).title("Search test"));

    cursive.run();

    Ok(())
}
