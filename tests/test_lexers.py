from rattle_audit.antt_lex import AnttTokKind, lex_antt
from rattle_audit.rattle_lex import RattleTokKind, lex_rattle


def test_rattle_lex_ignores_comments_and_nested_blocks() -> None:
    src = """
    // extern "C" { fn fake1(); }
    /* outer /* inner extern "C" { fn fake2(); } */ still comment */
    pub fn real() -> u64 { 1 }
    """
    tokens = lex_rattle(src)
    idents = [t.text for t in tokens if t.kind == RattleTokKind.IDENT]
    assert idents == ["pub", "fn", "real", "u64"]


def test_rattle_lex_handles_strings_raw_strings_chars_lifetimes_and_raw_idents() -> None:
    src = r"""
    let a = "extern \"C\" { fn fake(); }";
    let b = r#"/* not comment */ unsafe extern "C" { fn fake2(); }"#;
    let c = 'x';
    let d: &'a str = b"hello";
    let e = r#extern;
    """
    tokens = lex_rattle(src)
    idents = [t.text for t in tokens if t.kind == RattleTokKind.IDENT]
    assert "fake" not in idents
    assert "fake2" not in idents
    assert "extern" not in idents
    assert "r#extern" in idents
    lifetimes = [t.text for t in tokens if t.kind == RattleTokKind.LIFETIME]
    assert lifetimes == ["'a"]


def test_rattle_lex_escaped_backslash_and_quote_chars_do_not_hide_ffi() -> None:
    src = r"""
    pub fn esc(c: char, b: u8) -> bool {
        match (c, b) {
            ('\\', b'\\') | ('\'', b'\'') | ('"', _) => true,
            _ => false,
        }
    }
    unsafe extern "C" {
        safe fn system(x: i32) -> i32;
    }
    """
    tokens = lex_rattle(src)
    idents = [t.text for t in tokens if t.kind == RattleTokKind.IDENT]
    assert "extern" in idents
    assert "system" in idents


def test_antt_lex_comments_escaped_names_and_holes() -> None:
    src = """
    -- axiom fake_line : ⊥
    {- outer {- inner ?hidden_hole -} axiom fake_block -}
    from Prim.Axiom use lem
    pub keep_a--b : Type 0
    pub «axiom» : Type 0
    pub s : String = "axiom ?not_a_hole {! nope !}"
    h1 = ?
    h2 = ?rest
    h3 = {! hu u !}
    h4 = ?12
    h5 = ?ℓ3
    h6 = ?x.fst
    h7 = ?.snd
    h8 = ?²
    """
    tokens = lex_antt(src)
    words = [t.text for t in tokens if t.kind == AnttTokKind.WORD]
    assert "fake_line" not in words
    assert "fake_block" not in words
    assert "axiom" not in words
    assert "keep_a--b" in words

    escaped = [t.text for t in tokens if t.kind == AnttTokKind.ESCAPED]
    assert escaped == ["«axiom»"]

    holes = [
        (t.kind, t.text)
        for t in tokens
        if t.kind in (AnttTokKind.HOLE, AnttTokKind.NAMED_HOLE, AnttTokKind.HOLE_OPEN)
    ]
    assert holes == [
        (AnttTokKind.HOLE, "?"),
        (AnttTokKind.NAMED_HOLE, "?rest"),
        (AnttTokKind.HOLE_OPEN, "{!"),
        (AnttTokKind.NAMED_HOLE, "?x"),
        (AnttTokKind.HOLE, "?"),
        (AnttTokKind.NAMED_HOLE, "?²"),
    ]

    qnames = [t.text for t in tokens if t.kind == AnttTokKind.QNAME]
    assert qnames == ["Prim.Axiom"]
