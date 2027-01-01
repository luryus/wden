use cursive::{
    Cursive,
    view::{Scrollable, ViewWrapper},
    views::{Dialog, SelectView},
    wrap_impl,
};
use serde::{Deserialize, Serialize};

use super::util::cursive_ext::CursiveExt;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub enum CollectionSelection {
    #[default]
    All,
    Unassigned,
    Collection(String),
}

struct CollectionFilterDialog {
    dialog: Dialog,
}

impl ViewWrapper for CollectionFilterDialog {
    wrap_impl!(self.dialog: Dialog);
}

impl CollectionFilterDialog {
    fn new<S: Fn(&mut Cursive, CollectionSelection) + 'static + Clone + Send + Sync>(
        collections: Vec<(String, String)>,
        selection_callback: S,
    ) -> Self {
        let mut sel = SelectView::new();

        sel.add_item("All", CollectionSelection::All);
        sel.add_item("Unassigned", CollectionSelection::Unassigned);

        for (name, id) in collections {
            sel.add_item(name, CollectionSelection::Collection(id));
        }

        let cb2 = selection_callback.clone();
        sel.set_on_submit(move |siv, sel| {
            siv.pop_layer();
            cb2(siv, sel.clone());
        });

        let dialog = Dialog::around(sel.scrollable())
            .title("Collections")
            .dismiss_button("Cancel")
            .button("Reset", move |siv| {
                siv.pop_layer();
                selection_callback(siv, CollectionSelection::All)
            });

        CollectionFilterDialog { dialog }
    }
}

pub fn show_collection_filter<S>(cursive: &mut Cursive, selection_callback: S)
where
    S: Fn(&mut Cursive, CollectionSelection) + Clone + 'static + Send + Sync,
{
    let ud = cursive.get_user_data().with_unlocked_state().unwrap();

    let collections = ud.collections();
    let Some(user_keys) = ud.decrypt_keys() else {
        cursive.add_layer(Dialog::info(
            "Could not decrypt user keys to load collections.",
        ));
        return;
    };
    let mut collection_items: Vec<_> = {
        let org_keys = ud.get_org_key_cache_for_vault(&user_keys);
        let resolve_org_keys = ud.organization_key_resolver(&org_keys);

        collections
            .values()
            .filter_map(|c| {
                resolve_org_keys(&c.organization_id, &user_keys)
                    .map(|keys| (c.name.decrypt_to_string(&keys), c.id.clone()))
            })
            .collect()
    };
    collection_items.sort_unstable_by(|a, b| a.0.cmp(&b.0));

    let dialog = CollectionFilterDialog::new(collection_items, selection_callback);
    cursive.add_layer(dialog);
}
