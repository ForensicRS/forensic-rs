//! A record holding a date no Windows host could have written says so, whatever parser set it.

use forensic_rs::prelude::*;
use forensic_rs::provenance::AnomalyFlags;
use forensic_rs::utils::testing::test_provenance_id;

fn record() -> ForensicData {
    ForensicData::new("h", Artifact::UNKNOWN, test_provenance_id())
}

fn flagged(time: ForensicTimestamp) -> bool {
    let mut data = record();
    data.set("x.time", time);
    data.anomalies().has(AnomalyFlags::IMPLAUSIBLE_TIMESTAMP)
}

#[test]
fn times_outside_1980_to_2100_are_flagged() {
    for filetime in [1, 0x8000_0000_0000_0000, 0x7FFF_35F4_F06C_7FFF, u64::MAX] {
        assert!(
            flagged(ForensicTimestamp::from_win_filetime(filetime)),
            "{filetime:#x}"
        );
    }
    assert!(flagged(ForensicTimestamp::from_unix_secs(315_532_799)));
    assert!(flagged(ForensicTimestamp::from_unix_secs(4_102_444_800)));
}

#[test]
fn ordinary_and_unset_times_are_not_flagged() {
    for seconds in [315_532_800, 1_700_000_000, 4_102_444_799] {
        assert!(
            !flagged(ForensicTimestamp::from_unix_secs(seconds)),
            "{seconds}"
        );
    }
    // Zero in the source format means "not set": FILETIME 0, Unix 0, OLE 0, HFS+ 0.
    assert!(!flagged(ForensicTimestamp::from_win_filetime(0)));
    assert!(!flagged(ForensicTimestamp::from_unix_secs(0)));
    assert!(!flagged(ForensicTimestamp::from_unix_secs(-2_209_161_600)));
    assert!(!flagged(ForensicTimestamp::from_hfs_plus(0)));
}

#[test]
fn every_way_of_adding_a_field_checks_it() {
    let bad = || Field::Date(ForensicTimestamp::from_win_filetime(u64::MAX));

    let mut added = record();
    added.add_field("x.time", bad());
    let mut inserted = record();
    inserted.insert(Text::Borrowed("x.time"), bad());
    let mut extended = record();
    extended.extend_from(inserted.clone());

    for data in [added, inserted, extended] {
        assert!(data.anomalies().has(AnomalyFlags::IMPLAUSIBLE_TIMESTAMP));
    }
}

#[test]
fn the_flag_is_named_and_says_which_field() {
    let mut data = record();
    data.set("x.time", ForensicTimestamp::from_win_filetime(u64::MAX));

    let names: Vec<_> = data.anomalies().flags().names().collect();
    assert_eq!(names, ["implausible_timestamp"]);
    let detail = &data.anomalies().details()[0];
    assert!(format!("{detail:?}").contains("x.time"), "{detail:?}");
}
