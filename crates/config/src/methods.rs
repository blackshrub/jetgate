//! Finds the sites whose rules go by the method of a request. Some applications carry out another method than the one that a request begins with, if the
//! visitor names it in a header or in the query. So the server has to hold these rules against both.
use crate::{
    late::inside,
    model::{ByMethod, Config, Step},
    value::{Text, Value},
};

/// Says so in all sites. `is_translated`: the files are those of another server.
///
/// With nginx and the others, such a rule goes by the first line only, and it is often there to keep out what no browser sends. The editor of WordPress
/// saves with POST and names PUT, and that has to work as before. Who only reads has no reason to name anything else.
pub fn mark(config: &mut Config, is_translated: bool) {
    let Config { sites, maps, counters, .. } = config;
    let is_method = |value: &Value| matches!(value, Value::Method | Value::Request);
    let has_map = maps.iter().any(|map| [&map.from, &map.other].into_iter().chain(&map.values).any(|text| text.values().any(is_method)));
    let goes_by_it = |text: &Text| text.values().any(|value| is_method(value) || has_map && matches!(value, Value::Map(_)));
    for site in sites {
        let areas = site.areas();
        let is_so = areas.iter().any(|area| {
            let settings = &area.settings;
            settings.other_methods.is_some() || settings.limits.iter().any(|limit| goes_by_it(&counters[limit.counter].key))
        });
        let mut steps = areas.iter().flat_map(|area| &area.steps).chain(&site.steps);
        let is_so = is_so || steps.any(|step| looks(step, &goes_by_it));
        site.by_method = match () {
            () if !is_so => ByMethod::No,
            () if is_translated || site.area.settings.like_nginx => ByMethod::Reading,
            () => ByMethod::Always,
        };
    }
}

/// Whether a condition in this step looks at something, or a name that a condition may look at.
fn looks(step: &Step, at: &impl Fn(&Text) -> bool) -> bool {
    match step.inner() {
        Step::Set(_, text) => at(text),
        Step::If(branches) => {
            let mut tests = branches.iter().filter_map(|branch| branch.test.as_ref());
            tests.any(|test| test.texts().into_iter().any(at)) || inside(step).any(|step| looks(step, at))
        }
        _ => false,
    }
}
