// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Wire-shape golden for the broker protocol.
//!
//! Renders every message, field, enum value, reserved range and RPC that `build.rs` compiled (from
//! the descriptor set `protoc` emits) into a line-per-element text form and compares it with
//! `tests/golden/wire-shape.txt`. Any change to the wire shape, compatible or not, therefore shows
//! up in review as a diff of that file, independent of which rules `buf breaking` applies.
//!
//! After an intended proto change, regenerate the golden with
//! `OVSTORAGE_BLESS_WIRE_SHAPE=1 cargo test -p ovstorage-broker-protocol --test wire_shape`.

use std::fmt::Write as _;
use std::path::PathBuf;

use prost::Message as _;
use prost_types::{
    DescriptorProto, EnumDescriptorProto, FieldDescriptorProto, FileDescriptorSet,
    ServiceDescriptorProto,
};

const DESCRIPTOR_SET: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/broker_descriptor_set.bin"));

const BLESS_ENV: &str = "OVSTORAGE_BLESS_WIRE_SHAPE";

fn golden_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/wire-shape.txt")
}

/// Renders a descriptor `reserved` range, whose `end` is exclusive, as an inclusive range.
fn render_range(out: &mut String, indent: &str, start: Option<i32>, end_exclusive: Option<i32>) {
    let start = start.unwrap_or_default();
    let last = end_exclusive.unwrap_or_default() - 1;
    if start == last {
        writeln!(out, "{indent}reserved {start}").unwrap();
    } else {
        writeln!(out, "{indent}reserved {start} to {last}").unwrap();
    }
}

fn render_field(
    out: &mut String,
    indent: &str,
    message: &DescriptorProto,
    field: &FieldDescriptorProto,
) {
    let mut line = format!(
        "{indent}field {} {} {} {}",
        field.number(),
        field.name(),
        field.label().as_str_name(),
        field.r#type().as_str_name(),
    );
    if !field.type_name().is_empty() {
        write!(line, " {}", field.type_name()).unwrap();
    }
    if field.proto3_optional() {
        line.push_str(" proto3_optional");
    } else if let Some(index) = field.oneof_index {
        let oneof = usize::try_from(index)
            .ok()
            .and_then(|index| message.oneof_decl.get(index))
            .map_or("?", |decl| decl.name());
        write!(line, " oneof={oneof}").unwrap();
    }
    if !field.json_name().is_empty() {
        write!(line, " json={}", field.json_name()).unwrap();
    }
    if let Some(packed) = field.options.as_ref().and_then(|options| options.packed) {
        write!(line, " packed={packed}").unwrap();
    }
    out.push_str(&line);
    out.push('\n');
}

fn render_enum(out: &mut String, indent: &str, scope: &str, descriptor: &EnumDescriptorProto) {
    writeln!(out, "{indent}enum {scope}.{}", descriptor.name()).unwrap();
    let inner = format!("{indent}  ");
    for value in &descriptor.value {
        writeln!(out, "{inner}value {} {}", value.number(), value.name()).unwrap();
    }
    for range in &descriptor.reserved_range {
        // Enum reserved ranges are inclusive in the descriptor.
        let (start, end) = (range.start(), range.end());
        if start == end {
            writeln!(out, "{inner}reserved {start}").unwrap();
        } else {
            writeln!(out, "{inner}reserved {start} to {end}").unwrap();
        }
    }
    for name in &descriptor.reserved_name {
        writeln!(out, "{inner}reserved \"{name}\"").unwrap();
    }
}

fn render_message(out: &mut String, indent: &str, scope: &str, message: &DescriptorProto) {
    let full_name = format!("{scope}.{}", message.name());
    let map_entry = message
        .options
        .as_ref()
        .is_some_and(|options| options.map_entry());
    let suffix = if map_entry { " map_entry" } else { "" };
    writeln!(out, "{indent}message {full_name}{suffix}").unwrap();
    let inner = format!("{indent}  ");
    for field in &message.field {
        render_field(out, &inner, message, field);
    }
    for range in &message.reserved_range {
        render_range(out, &inner, range.start, range.end);
    }
    for name in &message.reserved_name {
        writeln!(out, "{inner}reserved \"{name}\"").unwrap();
    }
    for nested in &message.enum_type {
        render_enum(out, &inner, &full_name, nested);
    }
    for nested in &message.nested_type {
        render_message(out, &inner, &full_name, nested);
    }
}

fn render_service(out: &mut String, scope: &str, service: &ServiceDescriptorProto) {
    writeln!(out, "service {scope}.{}", service.name()).unwrap();
    for method in &service.method {
        let stream = |streaming: bool| if streaming { "stream " } else { "" };
        writeln!(
            out,
            "  rpc {} ({}{}) returns ({}{})",
            method.name(),
            stream(method.client_streaming()),
            method.input_type(),
            stream(method.server_streaming()),
            method.output_type(),
        )
        .unwrap();
    }
}

fn render_wire_shape(set: &FileDescriptorSet) -> String {
    let mut out = String::new();
    let mut files: Vec<_> = set.file.iter().collect();
    files.sort_by(|a, b| a.name().cmp(b.name()));
    for file in files {
        writeln!(
            out,
            "file {} package {} syntax {}",
            file.name(),
            file.package(),
            file.syntax()
        )
        .unwrap();
        let scope = format!(".{}", file.package());
        for message in &file.message_type {
            render_message(&mut out, "", &scope, message);
        }
        for descriptor in &file.enum_type {
            render_enum(&mut out, "", &scope, descriptor);
        }
        for service in &file.service {
            render_service(&mut out, &scope, service);
        }
        out.push('\n');
    }
    out
}

fn compiled_wire_shape() -> String {
    let set =
        FileDescriptorSet::decode(DESCRIPTOR_SET).expect("build.rs emits a valid descriptor set");
    render_wire_shape(&set)
}

#[test]
fn wire_shape_matches_golden() {
    let actual = compiled_wire_shape();
    let path = golden_path();
    if std::env::var_os(BLESS_ENV).is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; set {BLESS_ENV}=1 to create it",
            path.display()
        )
    });
    // Compare line by line so the failure names the first divergent element rather than dumping
    // both files.
    for (index, (expected_line, actual_line)) in expected.lines().zip(actual.lines()).enumerate() {
        assert_eq!(
            expected_line,
            actual_line,
            "wire shape differs from {} at line {}; if the proto change is intended (see the \
             protocol README's schema-evolution rules), rerun with {BLESS_ENV}=1 and commit the \
             golden",
            path.display(),
            index + 1,
        );
    }
    assert_eq!(
        expected.lines().count(),
        actual.lines().count(),
        "wire shape in {} has a different number of elements; if the proto change is intended, \
         rerun with {BLESS_ENV}=1 and commit the golden",
        path.display(),
    );
}

/// The golden covers every RPC of every compiled service, so a request or response type swap on
/// any RPC is caught.
#[test]
fn wire_shape_lists_every_rpc() {
    let set = FileDescriptorSet::decode(DESCRIPTOR_SET).unwrap();
    let shape = render_wire_shape(&set);
    let rpc_count: usize = set
        .file
        .iter()
        .flat_map(|file| &file.service)
        .map(|service| service.method.len())
        .sum();
    assert!(rpc_count > 0, "descriptor set carries no RPCs");
    assert_eq!(
        shape
            .lines()
            .filter(|line| line.trim_start().starts_with("rpc "))
            .count(),
        rpc_count
    );
}

/// A field-type change at an unchanged number is the break the golden exists to catch; pin that
/// the rendering distinguishes it.
#[test]
fn field_type_change_alters_the_rendered_shape() {
    let mut set = FileDescriptorSet::decode(DESCRIPTOR_SET).unwrap();
    let before = render_wire_shape(&set);
    let field = set
        .file
        .iter_mut()
        .flat_map(|file| file.message_type.iter_mut())
        .flat_map(|message| message.field.iter_mut())
        .find(|field| field.type_name().is_empty())
        .expect("some field has a scalar type");
    let replacement = if field.r#type() == prost_types::field_descriptor_proto::Type::Bytes {
        prost_types::field_descriptor_proto::Type::String
    } else {
        prost_types::field_descriptor_proto::Type::Bytes
    };
    field.set_type(replacement);
    assert_ne!(before, render_wire_shape(&set));
}
