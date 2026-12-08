use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const ONE: &str = include_str!("native_manual/manual_one.ci");
const TWO: &str = include_str!("native_manual/manual_two.ci");

static MANUAL_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TestFiles(PathBuf);

impl TestFiles {
    fn new() -> Self {
        let seq = MANUAL_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "cicode-manual-{}-{}-{}",
            std::process::id(),
            stamp,
            seq
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn compile(&self, input: &str, output: Option<&Path>) -> Output {
        let file = self.0.join("source.ci");
        fs::write(&file, input).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cicode"));
        cmd.arg("compile")
            .arg(file)
            .args(["--target", "dec-native-manual"]);
        if let Some(output) = output {
            cmd.arg("-o").arg(output);
        }
        cmd.output().unwrap()
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn both_manuals_preserve_operations_and_order() {
    let files = TestFiles::new();
    for (input, module, operations) in [
        (
            ONE,
            "manual_one_view",
            ["show_exposed_perimeter", "show_occupied_area"],
        ),
        (
            TWO,
            "manual_two_view",
            [
                "show_signed_contact_current",
                "show_absolute_contact_burden",
            ],
        ),
    ] {
        let expected = format!(
            "use local::{module}:\n    {}, {}\n\ndec main() -> ():\n    let _observation_1 = {}()\n    let _observation_2 = {}()\n",
            operations[0], operations[1], operations[0], operations[1]
        );
        let run = files.compile(input, None);
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        assert_eq!(run.stdout, expected.as_bytes());
    }
    let twice = files.compile(&ONE.replace("occupied_area", "exposed_perimeter"), None);
    assert!(twice.status.success());
    let source = String::from_utf8(twice.stdout).unwrap();
    assert_eq!(source.matches("= show_exposed_perimeter()").count(), 2);
    assert!(source.contains("    show_exposed_perimeter\n"));
}

#[test]
fn unsuitable_graphs_fail_before_replacing_output() {
    let files = TestFiles::new();
    let output = files.0.join("main.dec");
    fs::write(&output, b"previous complete output\n").unwrap();
    let mut nested = ONE.to_owned();
    nested = nested.replace("        observe setup on \"exposed_perimeter\" passively without-back-reaction\n        yielding immutable report result_1", "        when false:\n            observe setup on \"exposed_perimeter\" passively without-back-reaction\n            yielding immutable report result_1");
    for (name, source) in [
        (
            "setup",
            ONE.replacen("aod.manual1.RC-035.two-square-fold", "unregistered", 1),
        ),
        ("guard", ONE.replace("verify setup ==", "verify setup !=")),
        ("hold", ONE.replace("HOLD_MANUAL_SETUP", "HOLD_OTHER")),
        (
            "falsifier",
            ONE.replace("        setup !=", "        setup =="),
        ),
        (
            "order",
            ONE.replace("emit result_1, result_2", "emit result_2, result_1"),
        ),
        (
            "predecessor",
            ONE.replace("after observation_1", "after admit_setup"),
        ),
        (
            "metric",
            ONE.replace("occupied_area", "absolute_contact_burden"),
        ),
        ("subject", ONE.replace("observe setup on", "observe 1 on")),
        ("conditional", nested),
        (
            "extra scope",
            format!("{ONE}\n{}", TWO.strip_prefix("use lexicon core").unwrap()),
        ),
        (
            "extra use",
            ONE.replace("use lexicon core", "use lexicon core\nuse scope imported"),
        ),
    ] {
        let run = files.compile(&source, Some(&output));
        assert!(!run.status.success(), "accepted {name}");
        assert_eq!(
            fs::read(&output).unwrap(),
            b"previous complete output\n",
            "{name}"
        );
    }
}

#[test]
fn dag_only_and_unrelated_ast_are_rejected() {
    use cicode_backends::{Target, compile_dag, compile_scope};
    use cicode_core::lexicon::LexiconRegistry;
    use cicode_front::checker::check_source;
    let registry = LexiconRegistry::with_builtins().unwrap();
    let one = check_source("one.ci", ONE, &registry, true);
    let other = check_source(
        "other.ci",
        &ONE.replace("occupied_area", "exposed_perimeter"),
        &registry,
        true,
    );
    assert!(compile_dag(&one.dags[0], Target::DecNativeManual).is_err());
    assert!(
        compile_scope(
            &one.dags[0],
            other.program.scopes.first(),
            Target::DecNativeManual
        )
        .is_err()
    );
}
