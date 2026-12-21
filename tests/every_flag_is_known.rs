//! A flag with a name must be a known one wherever anomalies are reported.

use forensic_rs::capabilities::value::CapabilityValue;
use forensic_rs::pipeline::finding::AnomalyTally;
use forensic_rs::prelude::*;
use forensic_rs::provenance::AnomalyFlags;

fn every_flag() -> Vec<(AnomalyFlags, &'static str)> {
    (0..32)
        .map(|bit| AnomalyFlags::from_bits_retain(1 << bit))
        .filter_map(|flag| flag.names().next().map(|name| (flag, name)))
        .collect()
}

#[test]
fn the_tally_recognizes_every_named_flag() {
    for (flag, name) in every_flag() {
        let mut anomalies = Anomalies::empty();
        anomalies.add(flag);
        let mut tally = AnomalyTally::new();
        tally.record(&anomalies);
        let titles: Vec<String> = tally
            .into_findings()
            .iter()
            .map(|f| f.title.to_string())
            .collect();
        assert_eq!(titles.len(), 1, "{name}: {titles:?}");
        assert!(!titles[0].contains("recognize"), "{name}: {titles:?}");
        assert!(!titles[0].contains("unrecognized"), "{name}: {titles:?}");
    }
}

#[test]
fn a_capability_value_names_every_named_flag() {
    for (flag, name) in every_flag() {
        let mut anomalies = Anomalies::empty();
        anomalies.add(flag);
        let value = CapabilityValue::from(&anomalies);
        assert!(format!("{value:?}").contains(name), "{name}: {value:?}");
    }
}
