use super::render;

/// The results of a bulk recovery contain federation names and error messages,
/// which a malicious federation can choose. They must be shown literally, so
/// the code rendering them must not use any API that parses HTML.
#[test]
fn bulk_recovery_results_are_never_parsed_as_html() {
    let page = render("Running").into_string();
    let show_results = page
        .split_once("function showResults()")
        .expect("page renders the recovery results")
        .1
        .split_once("</script>")
        .expect("script is closed")
        .0;

    assert!(show_results.contains("f.error"));
    assert!(show_results.contains("r.name"));
    assert!(show_results.contains("createTextNode"));
    for html_sink in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
    ] {
        assert!(
            !show_results.contains(html_sink),
            "recovery results must not be rendered with {html_sink}"
        );
    }
}
