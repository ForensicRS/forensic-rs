//! Checking a parser's records against its declared fields
//! ([`ParserDescriptor::fields`]).

use std::collections::BTreeMap;

use crate::data::ForensicData;
use crate::dictionary::{ARTIFACT_HOST, ARTIFACT_NAME};
use crate::traits::forensic::{FieldType, ParserDescriptor};

/// Fails, listing every violation, unless `descriptor` declares its fields
/// and every record conforms. Also fails on an empty `records`: a test that
/// produced nothing has checked nothing.
#[track_caller]
pub fn assert_records_conform<'a>(
    descriptor: &ParserDescriptor,
    records: impl IntoIterator<Item = &'a ForensicData>,
) {
    assert!(
        !descriptor.fields.is_empty(),
        "parser `{}` declares no fields (ParserDescriptor::with_fields)",
        descriptor.id
    );
    let mut checked = 0usize;
    let mut problems: BTreeMap<String, usize> = BTreeMap::new();
    for record in records {
        checked += 1;
        for violation in descriptor.field_violations(record) {
            *problems.entry(violation.to_string()).or_default() += 1;
        }
    }
    assert!(checked > 0, "no records to check for `{}`", descriptor.id);
    if !problems.is_empty() {
        let list: Vec<String> = problems
            .into_iter()
            .map(|(p, n)| format!("  {p} ({n} records)"))
            .collect();
        panic!(
            "parser `{}`: {checked} records, fields not as declared:\n{}",
            descriptor.id,
            list.join("\n")
        );
    }
}

/// Rust source for a `&[FieldSpec]` describing what `records` actually
/// carry: every field name with its type, `required` when every record has
/// it. A starting point for a declaration, to be read and corrected against
/// the parser's code (a test corpus rarely exercises every optional field,
/// and a family of dynamic names should become one `FieldSpec::family`).
pub fn draft_field_specs<'a>(records: impl IntoIterator<Item = &'a ForensicData>) -> String {
    let mut seen: BTreeMap<String, (Vec<FieldType>, usize)> = BTreeMap::new();
    let mut total = 0usize;
    for record in records {
        total += 1;
        for (name, value) in record.iter() {
            if name == ARTIFACT_HOST || name == ARTIFACT_NAME {
                continue;
            }
            let entry = seen.entry(name.to_string()).or_default();
            let ty = FieldType::of(value);
            if !entry.0.contains(&ty) {
                entry.0.push(ty);
            }
            entry.1 += 1;
        }
    }
    let mut out = String::new();
    for (name, (types, count)) in seen {
        let ty = match types.as_slice() {
            [one] => format!("FieldType::{one:?}"),
            many if many
                .iter()
                .all(|t| matches!(t, FieldType::U64 | FieldType::I64)) =>
            {
                "FieldType::Integer".to_string()
            }
            many if many.iter().all(|t| *t == FieldType::Any) => "FieldType::Any".to_string(),
            many => format!("FieldType::Any /* seen: {many:?} */"),
        };
        let kind = if count == total {
            "required"
        } else {
            "optional"
        };
        out.push_str(&format!("    FieldSpec::{kind}({name:?}, {ty}),\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::Artifact;
    use crate::traits::forensic::{FieldSpec, FieldViolation};
    use crate::utils::testing::test_provenance_id;

    const FIELDS: &[FieldSpec] = &[
        FieldSpec::required("event.code", FieldType::U64),
        FieldSpec::optional("user.name", FieldType::Text),
        FieldSpec::optional("flag", FieldType::Bool),
        FieldSpec::family("winlog.event_data.", FieldType::Text),
    ];

    fn descriptor() -> ParserDescriptor {
        ParserDescriptor::new("test.schema", "t", "t", "1").with_fields(FIELDS)
    }

    fn record() -> ForensicData {
        let mut d = ForensicData::new("H", Artifact::UNKNOWN, test_provenance_id());
        d.set("event.code", 4624u64);
        d.set("winlog.event_data.TargetUserName", "bob");
        d
    }

    #[test]
    fn a_conforming_record_has_no_violations() {
        assert!(descriptor().field_violations(&record()).is_empty());
        assert_records_conform(&descriptor(), [&record()]);
    }

    #[test]
    fn undeclared_wrong_type_and_missing_required_are_reported() {
        let mut d = ForensicData::new("H", Artifact::UNKNOWN, test_provenance_id());
        d.set("flag", 1u64);
        d.set("surprise", "x");
        let v = descriptor().field_violations(&d);
        assert!(v.contains(&FieldViolation::WrongType {
            name: "flag".into(),
            expected: FieldType::Bool,
            found: FieldType::U64
        }));
        assert!(v.contains(&FieldViolation::Undeclared {
            name: "surprise".into()
        }));
        assert!(v.contains(&FieldViolation::MissingRequired {
            name: "event.code".into()
        }));
    }

    #[test]
    #[should_panic(expected = "declares no fields")]
    fn an_undeclared_parser_does_not_pass() {
        let bare = ParserDescriptor::new("test.bare", "t", "t", "1");
        assert_records_conform(&bare, [&record()]);
    }

    #[test]
    fn the_draft_lists_observed_fields() {
        let draft = draft_field_specs([&record()]);
        assert!(draft.contains(r#"FieldSpec::required("event.code", FieldType::U64)"#));
        assert!(!draft.contains("artifact.host"));
    }
}
