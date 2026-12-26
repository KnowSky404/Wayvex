use super::*;

#[test]
fn original_bytes_and_observations_survive_replacement() {
    let source = b"\t\r\nwayvex 2 9 0\r\ncandidate c route 0 down 18446744073709551615\r\n\
                   candidate ok reject\ngroup g first c ok\ndefault g\t";
    let mut owned = source.to_vec();
    let mut store = Store::new(Imported::parse(&owned).unwrap());
    owned.fill(0);
    let old = store.active();
    let view = old.view().unwrap();
    let outcome = view.explain(&Target::parse("host", "test.example").unwrap());
    let v1 = b"wayvex 1 0 0\ncandidate x direct\ngroup g x\ndefault g";
    store.replace(v1).unwrap();
    assert_eq!(old._source.as_ref(), source);
    assert_eq!(store.active()._source.as_ref(), v1);
    assert_eq!(outcome.candidate(), Some("ok"));
    assert_eq!(outcome.action(), Action::Reject);
}
