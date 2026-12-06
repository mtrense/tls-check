//! The project's license: the workspace's SPDX expression, the license files in the repository
//! root, the README's License section and the `just dist` archives must agree.

use std::path::PathBuf;

fn workspace_file(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// License file and a line its text must contain, per SPDX id of the workspace license.
const FILES: &[(&str, &str, &str)] = &[
    ("MIT", "LICENSE-MIT", "Permission is hereby granted, free of charge, to any"),
    ("Apache-2.0", "LICENSE-APACHE", "                        Version 2.0, January 2004"),
];

#[test]
fn workspace_license_is_dual_mit_apache() {
    // `CARGO_PKG_LICENSE` comes from `license.workspace = true`
    let ids: Vec<&str> = env!("CARGO_PKG_LICENSE").split(" OR ").collect();
    let known: Vec<&str> = FILES.iter().map(|(id, _, _)| *id).collect();
    assert_eq!(ids, known, "license expression changed: update FILES, the license files and the README");
}

#[test]
fn license_files_hold_the_license_texts() {
    for (id, file, line) in FILES {
        let text = workspace_file(file);
        assert!(text.lines().any(|l| l == *line), "{file} is not the {id} text");
    }
    let mit = workspace_file("LICENSE-MIT");
    assert!(
        mit.lines().any(|l| l.starts_with("Copyright (c) ") && !l.contains('[')),
        "LICENSE-MIT needs a filled-in copyright line"
    );
    // the full Apache text including the appendix (the How-to-apply section)
    let apache = workspace_file("LICENSE-APACHE");
    assert!(apache.contains("END OF TERMS AND CONDITIONS") && apache.contains("APPENDIX"));
}

#[test]
fn readme_names_both_licenses() {
    let readme = workspace_file("README.md");
    let start = readme.find("\n## License\n").expect("README has no `## License` section");
    let section = &readme[start..];
    for (_, file, _) in FILES {
        assert!(section.contains(&format!("({file})")), "README License section does not link {file}");
    }
}

#[test]
fn dist_archives_contain_the_license_files() {
    let justfile = workspace_file("Justfile");
    let recipe = |name: &str| -> String {
        let start =
            justfile.find(&format!("\n{name} target:\n")).unwrap_or_else(|| panic!("no `{name}` recipe"));
        justfile[start + 1..]
            .lines()
            .skip(1)
            .take_while(|l| l.is_empty() || l.starts_with(' '))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let dist = recipe("dist");
    let copy = dist
        .lines()
        .find(|l| l.contains("cp ") && l.contains("README.md"))
        .expect("`dist` copies the README");
    let check = recipe("dist-check");
    for (_, file, _) in FILES {
        assert!(copy.contains(file), "`just dist` does not pack {file}");
        assert!(check.contains(file), "`just dist-check` does not check {file}");
    }
}
