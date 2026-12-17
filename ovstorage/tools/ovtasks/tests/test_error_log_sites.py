# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the Error-level log site gate.

The gate passes on the live tree, so these drive its scanner and its list check
with synthetic sources: each Error spelling is found with its line, comments,
strings and test code are not, and a site must match exactly one listed entry
while each entry must still match a site.
"""

import _error_log_sites as els


def test_every_rust_error_spelling_is_found_with_its_line():
    text = (
        "fn f() {\n"
        '    error!("a");\n'
        '    tracing::error!(target: "t", "b");\n'
        '    log::error!("c");\n'
        '    tracing::event!(tracing::Level::ERROR, "d");\n'
        '    log::log!(target: "t", log::Level::Error, "e");\n'
        '    host.log(ffi::LogLevelV1::Error, "target", "f");\n'
        "}\n"
    )
    assert [line for line, _call in els.rust_sites(text)] == [2, 3, 4, 5, 6, 7]


def test_lower_levels_and_compile_error_are_not_sites():
    text = (
        'fn f() {\n    warn!("a");\n    tracing::info!("b");\n'
        '    host.log(ffi::LogLevelV1::Warn, "t", "c");\n'
        '    compile_error!("d");\n'
        "    let level = ffi::LogLevelV1::Error;\n}\n"
    )
    assert els.rust_sites(text) == []


def test_comments_and_strings_are_not_sites():
    text = '// error!("a")\n/* tracing::error!("b") */\nlet s = "error!(c)";\n'
    assert els.rust_sites(text) == []


def test_a_call_text_carries_its_message_across_lines():
    text = 'fn f() {\n    tracing::error!(\n        code = 1,\n        "stranded state"\n    );\n}\n'
    [(line, call)] = els.rust_sites(text)
    assert line == 2
    assert "stranded state" in call


def test_cfg_test_items_are_skipped_and_code_after_them_is_not():
    text = (
        "#[cfg(test)]\nmod tests {\n    fn t() { error!(\"in test\"); }\n}\n"
        "#[cfg(all(test, unix))]\nfn helper() { error!(\"helper\"); }\n"
        "#[cfg(not(test))]\nfn shipped() { error!(\"shipped\"); }\n"
    )
    [(line, call)] = els.rust_sites(text)
    assert line == 8
    assert "shipped" in call


def test_shipped_code_after_a_cfg_test_field_is_still_scanned():
    text = (
        "struct S {\n    a: u8,\n    #[cfg(test)]\n    seam: bool,\n}\n"
        'impl S {\n    fn g() { error!("after field"); }\n}\n'
    )
    [(line, call)] = els.rust_sites(text)
    assert line == 7
    assert "after field" in call


def test_shipped_code_after_a_cfg_test_last_field_without_comma_is_still_scanned():
    text = 'struct S {\n    #[cfg(test)]\n    seam: [u8; 4]\n}\nfn g() { error!("x"); }\n'
    assert [line for line, _call in els.rust_sites(text)] == [5]


def test_shipped_code_after_a_cfg_test_struct_literal_field_is_still_scanned():
    text = (
        "fn root() -> S {\n    let s = S {\n        a: 1,\n        #[cfg(test)]\n"
        "        seam: false,\n    };\n"
        '    error!("after literal");\n    s\n}\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [7]


def test_the_body_after_a_cfg_test_parameter_is_still_scanned():
    text = (
        "fn f(\n    a: u8,\n    #[cfg(test)] observe: Option<Box<dyn Fn()>>,\n) {\n"
        '    error!("in body");\n}\n'
        "fn h(#[cfg(test)] observe: u8) {\n"
        '    error!("in second body");\n}\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [5, 8]


def test_a_cfg_test_item_under_further_attributes_is_skipped():
    text = '#[cfg(test)]\n#[allow(dead_code)]\nfn t() { error!("test"); }\nfn g() { error!("x"); }\n'
    assert [line for line, _call in els.rust_sites(text)] == [4]


def test_event_with_parent_or_name_before_the_level_is_found():
    text = (
        'tracing::event!(parent: &span, tracing::Level::ERROR, "a");\n'
        'tracing::event!(target: "t", parent: None, Level::ERROR, "b");\n'
        'tracing::event!(name: "n", parent: &span, Level::WARN, "c");\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [1, 2]


def test_event_metadata_with_a_nested_comma_is_skipped_whole():
    text = (
        'tracing::event!(target: concat!(module_path!(), "::t"), Level::ERROR, "a");\n'
        'tracing::event!(target: concat!(module_path!(), "::t"), Level::WARN, "b");\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [1]


def test_a_comment_before_instrument_err_does_not_hide_it():
    text = '#[instrument(\n    skip_all,\n    // surface failures\n    err,\n)]\nfn a() {}\n'
    assert [line for line, _call in els.rust_sites(text)] == [1]


def test_the_body_after_a_cfg_test_last_generic_parameter_is_still_scanned():
    text = (
        "fn connect<T, #[cfg(test)] const TRACE: bool>(t: T) -> Result<()> {\n"
        '    error!("in body");\n}\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [2]


def test_a_cfg_test_fn_with_a_return_type_is_skipped():
    text = '#[cfg(test)]\nfn t() -> u8 { error!("test"); 0 }\nfn g() { error!("x"); }\n'
    assert [line for line, _call in els.rust_sites(text)] == [3]


def test_a_cfg_test_fn_with_a_generic_return_type_is_skipped():
    text = (
        "#[cfg(test)]\nfn helper() -> Result<()> {\n    error!(\"test\");\n    Ok(())\n}\n"
        "#[cfg(test)]\nfn t() -> Option<u8> { error!(\"test\"); None }\n"
        "#[cfg(test)]\nfn m() -> HashMap<u8, Vec<String>> { error!(\"test\"); HashMap::new() }\n"
        'fn shipped() { error!("x"); }\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [10]


def test_a_cfg_test_method_returning_a_generic_type_is_skipped():
    # The shape of `recover_as_first_open` in ovstorage-cache/src/byte.rs.
    text = (
        "impl ByteCache {\n"
        "    #[cfg(test)]\n"
        "    fn recover_as_first_open(&self) -> Result<RecoveryOutcome> {\n"
        '        error!("test");\n'
        "        self.recover_internal()\n"
        "    }\n"
        '    fn shipped(&self) { error!("x"); }\n'
        "}\n"
    )
    assert [line for line, _call in els.rust_sites(text)] == [7]


def test_a_cfg_test_generic_impl_is_skipped():
    text = (
        '#[cfg(test)]\nimpl<T: Clone> Foo<T> {\n    fn t() { error!("test"); }\n}\n'
        'impl Foo<u8> {\n    fn g() { error!("x"); }\n}\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [6]


def test_a_comparison_in_a_cfg_test_if_does_not_hide_the_next_shipped_site():
    text = 'fn g() {\n    #[cfg(test)]\n    if a < b { x(); }\n    error!("shipped");\n}\n'
    assert [line for line, _call in els.rust_sites(text)] == [4]


def test_a_comparison_in_a_cfg_test_literal_field_does_not_hide_the_next_field():
    text = (
        "fn g() -> S {\n    S {\n        #[cfg(test)]\n        near_limit: n < limit,\n"
        '        value: read().inspect_err(|e| error!("{e}"))?,\n    }\n}\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [5]


def test_a_greater_than_comparison_keeps_the_cfg_test_if_body_skipped():
    text = 'fn g() {\n    #[cfg(test)]\n    if a > b { error!("test"); }\n    error!("shipped");\n}\n'
    assert [line for line, _call in els.rust_sites(text)] == [4]


def test_a_closing_angle_on_its_own_line_ends_a_cfg_test_literal_field():
    text = (
        "fn g() -> S {\n    S {\n        #[cfg(test)]\n        observer: make::<\n            T,\n        >(),\n"
        '        value: read().inspect_err(|e| error!("{e}"))?,\n    }\n}\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [7]


def test_a_closing_angle_on_its_own_line_ends_a_cfg_test_field_declaration():
    text = (
        "struct S {\n    #[cfg(test)]\n    test: Foo<\n"
        "        LongTypeNameOne,\n        LongTypeNameTwo,\n    >,\n    value: u8,\n}\n"
    )
    blanked = els._blank_test_items(text)
    assert "test: Foo<" not in blanked
    assert "    value: u8,\n}\n" in blanked
    assert blanked.count("\n") == text.count("\n")


def test_a_cfg_test_fn_with_a_where_clause_is_skipped():
    text = (
        "#[cfg(test)]\nfn t<T, U>(t: T, u: U) -> Vec<T>\nwhere\n    T: Into<Vec<u8>>,\n    U: Clone,\n{\n"
        '    error!("test");\n    vec![t]\n}\nfn g() { error!("x"); }\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [10]


def test_cfg_test_items_with_commas_in_their_signature_are_skipped():
    text = (
        "#[cfg(test)]\npub(crate) async unsafe fn a(x: HashMap<u8, u8>, y: u8) { error!(\"t\"); }\n"
        "#[cfg(test)]\nimpl<A, B> Tr<A, B> for S where A: X, B: Y { fn f() { error!(\"t\"); } }\n"
        "#[cfg(test)]\nstruct P<A, B> where A: X, { a: A, b: B }\n"
        "#[cfg(test)]\nextern \"C\" fn c(a: u8, b: u8) { error!(\"t\"); }\n"
        'fn g() { error!("x"); }\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [9]


def test_a_cfg_test_const_generic_parameter_is_not_read_as_a_const_item():
    text = (
        "fn connect<T, #[cfg(test)] const TRACE: bool>(t: T, u: u8) -> Result<()> {\n"
        '    error!("in body");\n}\n'
        "#[cfg(test)]\nconst LIMIT: (u8, u8) = (1, 2);\n"
        'fn g() { error!("x"); }\n'
    )
    assert [line for line, _call in els.rust_sites(text)] == [2, 6]


def test_instrument_err_at_the_default_level_is_found():
    text = (
        "#[tracing::instrument(skip(self), err)]\nfn a() {}\n"
        "#[instrument(level = \"debug\", err(Display))]\nfn b() {}\n"
        "#[instrument(err(level = \"warn\"))]\nfn c() {}\n"
        "#[instrument(err(level = Level::DEBUG))]\nfn d() {}\n"
        "#[instrument(skip(err), fields(err = 1))]\nfn e() {}\n"
    )
    assert [line for line, _call in els.rust_sites(text)] == [1, 3]


def test_c_quoted_calls_are_not_sites_and_a_paren_in_a_message_keeps_the_call_whole():
    text = (
        'const char *s = "ovc_host_log_emit(OvStorage_PluginLogLevel_Error, x, y);";\n'
        'ovc_host_log_emit(OVSTORAGE_PLUGIN_LOG_LEVEL_ERROR, "t", "lost (state) here");\n'
    )
    [(line, call)] = els.c_sites(text)
    assert line == 2
    assert call.endswith('"lost (state) here")')


def test_c_host_emission_at_error_is_found_outside_comments():
    text = (
        "/* ovc_host_log_emit(OvStorage_PluginLogLevel_Error, x, y); */\n"
        'ovc_host_log_emit(OvStorage_PluginLogLevel_Warn, "t", "w");\n'
        'ovc_host_log_emit(OvStorage_PluginLogLevel_Error, "t", "lost");\n'
    )
    [(line, call)] = els.c_sites(text)
    assert line == 3
    assert "lost" in call


def test_scope_skips_test_code_build_tools_and_vendored_c():
    assert els.in_scope("ovstorage-core/ovstorage/src/loader.rs") == "rust"
    assert els.in_scope("ovstorage-core/ovstorage/tests/loader.rs") is None
    assert els.in_scope("ovstorage-core/ovstorage-plugin/src/marshal/tests.rs") is None
    assert els.in_scope("ovstorage-core/ovstorage/build.rs") is None
    assert els.in_scope("ovstorage-nucleus/nucleus-codegen/src/codegen.rs") is None
    assert els.in_scope("ovstorage-c-source/src/dispatch.c") == "c"
    assert els.in_scope("ovstorage-c-source/src/vendor/tomlc17/tomlc17.c") is None


ALLOWED = (("a.rs", "kept", "reason"),)


def test_a_listed_site_passes():
    assert els.check([("a.rs", 3, 'error!("kept")')], ALLOWED) == []


def test_an_unlisted_site_fails():
    problems = els.check([("a.rs", 3, 'error!("kept")'), ("b.rs", 9, 'error!("new")')], ALLOWED)
    assert problems == ["b.rs:9: Error-level log site is not listed"]


def test_an_entry_with_no_site_fails():
    assert els.check([], ALLOWED) == ["a.rs: listed site 'kept' no longer logs at Error"]


def test_an_entry_matching_two_sites_fails():
    sites = [("a.rs", 3, 'error!("kept")'), ("a.rs", 7, 'error!("kept again")')]
    assert els.check(sites, ALLOWED) == ["a.rs: listed fragment 'kept' matches 2 sites"]
