from pathlib import Path

from rattle_audit.antt_scan import scan_antt_file, scan_verdict_axioms_file
from rattle_audit.model import Severity
from rattle_audit.rattle_scan import scan_rattle_file


def test_rattle_scan_distinguishes_foreign_extern_from_exports_and_rattle_abi(
    tmp_path: Path,
) -> None:
    rt = tmp_path / "lib.rt"
    rt.write_text(
        """
#![dialect(Rust)]

unsafe extern "C" {
    safe fn system(cmd: &[u8; 16]) -> i32;
}

unsafe extern "Rattle" {
    pub safe fn allocate(size: usize) -> *mut u8;
}

#[unsafe(no_mangle)]
pub extern "C" fn exported_entry(x: u64) -> u64 {
    x + 1
}

asm fn fast_crc(x: u64) -> u64 {
    x
}

fn uses_unsafe(p: *const u8) -> u8 {
    unsafe { *p }
}
""",
        encoding="utf-8",
    )
    res = scan_rattle_file(rt, "pkg/src/lib.rt", check_unsafe_blocks=True)
    by_rule = [(f.rule, f.subject, f.severity) for f in res.findings]
    assert ("rattle.foreign_extern", "system", Severity.ERROR) in by_rule
    assert ("rattle.foreign_extern", "allocate", Severity.ERROR) not in by_rule
    assert ("rattle.foreign_extern", "exported_entry", Severity.ERROR) not in by_rule
    assert ("rattle.asm_fn", "fast_crc", Severity.WARNING) in by_rule
    assert ("rattle.rust_dialect", "dialect(Rust)", Severity.INFO) in by_rule
    assert ("rattle.unsafe_block", "unsafe:{", Severity.INFO) in by_rule


def test_rattle_scan_check_contracts_and_test_detection(tmp_path: Path) -> None:
    rt = tmp_path / "lib.rt"
    rt.write_text(
        """
pub fn contracted(x: u64) -> u64
    requires { x < 10 }
    ensures { result == x + 1 }
{
    x + 1
}

#[never_panics]
pub fn safe_helper(x: u64) -> u64 {
    x
}

pub fn missing_contract(x: u64) -> u64 {
    x
}

pub fn read_io() -> io::Result<u8> {
    Ok(1)
}

pub extern "C" fn exported_uncontracted(x: u64) -> u64 {
    x
}

#[never_panics]
asm fn private_asm(x: u64) -> u64 {
    x
}

pub fn after_asm(x: u64) -> u64 {
    x
}

impl State {
    pub fn uncontracted_method(&self) -> u64 {
        0
    }
}

pub fn main() {}

#[cfg(test)]
mod tests {
    #[test]
    pub fn test_helper_ignored() {}
}
""",
        encoding="utf-8",
    )
    res = scan_rattle_file(rt, "pkg/src/lib.rt", check_contracts=True)
    uncontracted = [f.subject for f in res.findings if f.rule == "rattle.uncontracted_pub_fn"]
    assert uncontracted == [
        "missing_contract",
        "read_io",
        "exported_uncontracted",
        "after_asm",
        "uncontracted_method",
    ]
    assert res.first_test_loc is not None


def test_antt_scan_clean_file_reports_no_findings(tmp_path: Path) -> None:
    antt = tmp_path / "Clean.antt"
    antt.write_text(
        "from RattleGenerated.Prelude use Bool, refl, true, ◌≡◌\npub ok : true ≡ true\nok = refl\n",
        encoding="utf-8",
    )
    assert scan_antt_file(antt, "pkg/lemmas/Clean.antt") == ()


def test_antt_scan_axioms_prim_axiom_and_holes(tmp_path: Path) -> None:
    antt = tmp_path / "Story.antt"
    antt.write_text(
        """
-- axiom comment_only : ⊥
from Prim.Axiom use Lem, Ac, lem, ac as choice
use Prim.Axiom.{PropResizing, resize}

axiom pub custom_cheat : ⊥

pub todo_one : ⊥
todo_one = ?

pub todo_two : ⊥
todo_two = ?named_hole

pub todo_three : ⊥
todo_three = {! probe !}
""",
        encoding="utf-8",
    )
    findings = scan_antt_file(antt, "pkg/lemmas/Story.antt")
    pairs = [(f.rule, f.subject) for f in findings]
    assert pairs == [
        ("antt.prim_axiom", "Prim.Axiom.lem"),
        ("antt.prim_axiom", "Prim.Axiom.ac"),
        ("antt.prim_axiom", "Prim.Axiom.resize"),
        ("antt.axiom", "custom_cheat"),
        ("antt.hole", "?"),
        ("antt.hole", "?named_hole"),
        ("antt.hole", "{!...!}"),
    ]


def test_verdict_axioms_scan_parses_foreign_and_logic_sections(tmp_path: Path) -> None:
    verdict = tmp_path / "reader.verdict.axioms"
    verdict.write_text(
        "this verdict is conditional: the program's MIR keeps `main`'s contract "
        "if these axioms hold\n\n"
        "axiom reader::command::system, of the symbol `system`\n"
        "    safe fn system(command: &[u8; 16384]) -> c_int\n\n"
        "Each also says that what it gives is valid at its type.\n\n"
        "this verdict is conditional: its proofs may use these axioms\n\n"
        "Prim.Axiom.lem : (P : Type ℓ) → IsProp P → Dec P\n\n"
        "Prim.Axiom.ac : Ac\n",
        encoding="utf-8",
    )
    findings = scan_verdict_axioms_file(verdict, "reader.verdict.axioms")
    pairs = [(f.rule, f.subject) for f in findings]
    assert pairs == [
        ("verdict.foreign_axiom", "reader::command::system"),
        ("verdict.logic_axiom", "Prim.Axiom.lem"),
        ("verdict.logic_axiom", "Prim.Axiom.ac"),
    ]

    bad_verdict = tmp_path / "corrupt.verdict.axioms"
    bad_verdict.write_text("unexpected garbage output\n", encoding="utf-8")
    bad_findings = scan_verdict_axioms_file(bad_verdict, "corrupt.verdict.axioms")
    assert len(bad_findings) == 1
    assert bad_findings[0].rule == "verdict.parse_error"
