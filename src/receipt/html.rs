use super::*;

/// Package text goes only in text nodes. Show invisible characters before escaping markup.
fn escape(value: &str) -> String {
    printable(value).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}

/// The same lines as in the terminal, with output from npm or Docker marked.
fn message_lines(message: &str) -> String {
    render_message(message).lines().map(escape).collect::<Vec<_>>().join("<br>")
}

fn since_baseline(page: &mut String, comparison: Option<&Comparison>) {
    if let Some(diff) = comparison {
        page.push_str("<h2>Since the baseline</h2><ul>");
        for line in changes(diff) {
            write!(page, "<li>{}</li>", escape(&line)).unwrap();
        }
        page.push_str("</ul>");
    }
}

fn articles(page: &mut String, packages: &[Package], conclusions: &Conclusions, comparison: Option<&Comparison>) {
    let mut previous = None;
    for finding in ordered(conclusions) {
        let proven = matches!(finding.verdict, Verdict::Proven { .. });
        let heading = heading(finding, conclusions);
        if previous != Some(heading) {
            write!(page, "<h2>{heading}</h2>").unwrap();
            previous = Some(heading);
        }
        let (verb, what) = action(&finding.behaviour);
        let badge = status(finding);
        let label = comparison.map_or(String::new(), |diff| format!(" &middot; {}", diff.label(&finding.behaviour)));
        let class = if secret_contact(finding, conclusions) { "alert" } else if proven { "proven" } else { "" };
        write!(page, "<article class=\"{class}\"><div>{verb} &middot; {badge}{label}</div><h3><bdi>{}</bdi></h3><dl>", escape(what)).unwrap();
        let rows = details(finding, packages, conclusions);
        for (label, value) in &rows {
            if !label.is_empty() {
                write!(page, "<dt>{}</dt>", label.trim()).unwrap();
            }
            write!(page, "<dd>{}</dd>", escape(value)).unwrap();
        }
        if proven && !rows.iter().any(|(label, _)| *label == "Only when") {
            page.push_str("<dt>Conditions</dt><dd>No extra condition was needed in the runs tested.</dd>");
        }
        if !matches!(finding.behaviour, Behaviour::Connect(_)) {
            page.push_str("<dt>Secret</dt><dd>The swap test applies to network contacts only.</dd>");
        }
        page.push_str("</dl></article>");
    }
}

fn import_section(page: &mut String, imports: &Imports, stopped: bool) {
    let found = &imports.conclusions;
    let summary = if stopped && found.findings.is_empty() { IMPORT_STOPPED.into() } else { import_summary(imports) };
    write!(page, "<h1>When imported: {summary}</h1>").unwrap();
    if imports.packages.is_empty() {
        return;
    }
    write!(page, "<p>{IMPORT_INTRO}</p>").unwrap();
    since_baseline(page, imports.comparison.as_ref());
    articles(page, &imports.packages, found, imports.comparison.as_ref());
    if let Some(reason) = &found.untested {
        write!(page, "<h2>Not tested on import</h2><p>{}</p>", message_lines(reason)).unwrap();
    }
    let skipped = not_checked(imports);
    if !skipped.is_empty() {
        write!(page, "<h2>Not checked on import</h2><p>{}.</p><ul>", not_checked_words(skipped.len())).unwrap();
        for line in skipped {
            write!(page, "<li><bdi>{}</bdi></li>", escape(&line)).unwrap();
        }
        page.push_str("</ul>");
    }
    write!(page, "<p>{IMPORT_LIMITS}</p>").unwrap();
}

/// With `imports`, the install was finished, and an `error` is from loading packages.
pub fn report(
    packages: &[Package],
    conclusions: &Conclusions,
    error: Option<&str>,
    downloads: &BTreeSet<String>,
    retry: Option<&str>,
    comparison: Option<&Comparison>,
    imports: Option<&Imports>,
) -> String {
    let mut page = String::from(include_str!("header.html"));
    if error.is_some() || conclusions.is_incomplete() || imports.is_some_and(|i| i.conclusions.is_incomplete()) {
        page.push_str("<strong class=\"alert\">INCOMPLETE INVESTIGATION</strong>");
    }
    if imports.is_some() {
        write!(page, "<h1>When installed: {}</h1>", summary(packages, conclusions)).unwrap();
    } else if error.is_some() && conclusions.findings.is_empty() {
        page.push_str("<h1>The investigation stopped before it could establish a cause.</h1>");
    } else {
        write!(page, "<h1>{}</h1>", summary(packages, conclusions)).unwrap();
    }
    since_baseline(&mut page, comparison);
    articles(&mut page, packages, conclusions, comparison);
    if let Some(message) = error {
        write!(page, "<h2>Where the investigation stopped</h2><p>{}</p>", message_lines(message)).unwrap();
    }
    if let Some(reason) = &conclusions.untested {
        write!(page, "<h2>Not tested</h2><p>{}</p>", message_lines(reason)).unwrap();
    }
    if !conclusions.unsettled.is_empty() {
        write!(page, "<h2>Unresolved</h2><p>{UNSETTLED}</p><ul>").unwrap();
        for doubt in &conclusions.unsettled {
            write!(page, "<li><bdi>{}</bdi></li>", escape(doubt)).unwrap();
        }
        page.push_str("</ul>");
    }
    if let Some(command) = retry {
        write!(page, "<h2>Retry with downloads</h2><p>{RETRY_WARNING}</p><code>{}</code>", escape(command)).unwrap();
    }
    write!(page, "<h2>Downloads replayed ({})</h2>", downloads.len()).unwrap();
    if !downloads.is_empty() {
        page.push_str("<ul>");
        for url in downloads {
            write!(page, "<li><bdi>{}</bdi></li>", escape(url)).unwrap();
        }
        page.push_str("</ul>");
    }
    match imports {
        Some(imports) => import_section(&mut page, imports, error.is_some()),
        None => write!(page, "<p>{NOT_IMPORTED}</p>").unwrap(),
    }
    let limits = if error.is_some() || imports.is_some() { LIMITS } else { limits(packages) };
    write!(page, "<footer><h2>Limits</h2><p>{limits}</p></footer></main></body></html>").unwrap();
    page
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_text_stays_visible_and_inert() {
        let attack = "<script>\"&'\u{1b}\n\u{202e}\u{2066}";
        let packages = [Package { name: attack.into(), location: attack.into(), version: attack.into(), scripts: None, files: None, missing_dev_dependencies: Vec::new(), chain: None }];
        let conclusions = Conclusions {
            findings: vec![Finding {
                behaviour: Behaviour::Connect(attack.into()),
                verdict: Verdict::Proven { causes: vec![Factors::from([Factor::Package(attack.into()), Factor::Env(attack.into())])] },
                rewritten: BTreeSet::new(),
            }],
            influence: BTreeMap::from([(attack.into(), Influence::Influences { found: BTreeSet::from([attack.into()]) })]),
            untested: Some(attack.into()),
            unsettled: BTreeSet::from([attack.into()]),
            ..Default::default()
        };
        let downloads = BTreeSet::from([format!("https://x.test/{attack}")]);
        let page = report(&packages, &conclusions, Some(attack), &downloads, Some(attack), None, None);
        assert!(page.contains("INCOMPLETE INVESTIGATION"));
        assert!(page.contains("Unavailable for &lt;script&gt;"));
        assert_eq!(page.matches(r"&lt;script&gt;&quot;&amp;&#39;\u{1b}\n\u{202e}\u{2066}").count(), 9);
        // Where it stopped and what was not tested are laid out in lines.
        assert_eq!(page.matches(r"<p>&lt;script&gt;&quot;&amp;&#39;\u{1b}<br>  | \u{202e}\u{2066}</p>").count(), 2);
        assert!(!page.contains(['\u{1b}', '\u{202e}', '\u{2066}']));
        assert!(!page.contains("<script") && !page.contains("href=") && !page.contains("src="));
    }

    #[test]
    fn important_contacts_come_first_and_unexplained_activity_is_separate() {
        let proven = Verdict::Proven { causes: vec![Factors::from([Factor::Package("p".into())])] };
        let mut conclusions = Conclusions::default();
        for behaviour in [
            Behaviour::Connect("unknown.test".into()), Behaviour::Write("/file".into()),
            Behaviour::Read("/credentials".into()), Behaviour::Connect("other.test".into()), Behaviour::Connect("secret.test".into()),
        ] {
            conclusions.findings.push(Finding { behaviour, verdict: proven.clone(), rewritten: BTreeSet::new() });
        }
        conclusions.findings[0].verdict = Verdict::Intermittent { seen: 2 };
        conclusions.influence.insert("secret.test".into(), Influence::Influences { found: BTreeSet::new() });
        let packages = [Package { name: "p".into(), location: "p".into(), version: "1".into(), scripts: None, files: None, missing_dev_dependencies: Vec::new(), chain: None }];
        let page = report(&packages, &conclusions, None, &BTreeSet::new(), None, None, None);
        assert_eq!(page.matches("<article").count(), 5);
        for text in [page, render(&packages, &conclusions)] {
            let order = ["secret.test", "other.test", "/credentials", "/file", "without a proven cause", "unknown.test"];
            assert!(order.map(|s| text.to_lowercase().find(s).unwrap()).is_sorted());
            assert!(text.contains("2 of 5 identical runs"));
        }

        // A secret that was sent matters more than a proven but harmless cause.
        conclusions.influence.insert("unknown.test".into(), Influence::Influences { found: BTreeSet::from(["NPM_TOKEN".into()]) });
        let accepted = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"), "error": null, "downloads": [], "packages": packages, "findings": [],
            "influence": {}, "by_cause": {}, "untested": null, "depends_on": {}
        });
        let accepted: crate::baseline::Baseline = serde_json::from_value(accepted).unwrap();
        let diff = accepted.compare(&packages, &conclusions);
        assert!(diff.fails());
        for diff in [None, Some(&diff)] {
            let page = report(&packages, &conclusions, None, &BTreeSet::new(), None, diff, None);
            for text in [page, render_comparison(&packages, &conclusions, diff)] {
                let start = if text.contains("<html") { "<h2>fake secrets affected" } else { "\nfake secrets affected" };
                let order = [start, "secret.test", "unknown.test", "proven causes", "other.test", "/credentials", "/file"];
                assert!(order.map(|s| text.to_lowercase().find(s).unwrap()).is_sorted(), "{text}");
                assert!(!text.to_lowercase().contains("without a proven cause"), "{text}");
                assert!(text.contains("1 behaviour has no proven cause") || text.contains("<html"), "{text}");
            }
        }
        let results = sarif(std::path::Path::new("package-lock.json"), &packages, &conclusions, None, None);
        let results = results["runs"][0]["results"].as_array().unwrap();
        let levels: Vec<_> = results.iter().map(|r| r["level"].as_str().unwrap()).collect();
        assert_eq!(levels, ["error", "error", "warning", "warning", "note"]);
        assert!(results[1]["message"]["text"].as_str().unwrap().starts_with("CONTACTS unknown.test (INTERMITTENT)"));
    }
}
