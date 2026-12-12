//! Appendix T: a card hands out its link once per arming. A reader that
//! takes the link and never sends GIVE cannot SELECT again and read it a
//! second time.

use threnody_core::Identity;
use threnody_core::invite::InviteLink;
use threnody_core::tap::{self, Card, Outcome, Reader};

const INS_GIVE: u8 = 0xD4;

#[test]
fn card_gives_its_link_once_per_arming_even_without_give() {
    let owner = Identity::generate().public();
    let link: InviteLink = format!(
        "threnody://{}@192.0.2.1:7450",
        owner.fingerprint().compact()
    )
    .parse()
    .unwrap();
    let mut card = Card::new(&link).unwrap();
    let mut reads = 0;
    for _ in 0..5 {
        let mut r = Reader::new(Identity::generate().public().fingerprint());
        // The reader goes away before GIVE.
        let out = tap::run(&mut r, |apdu| {
            if apdu[1] == INS_GIVE {
                None
            } else {
                Some(card.process(apdu))
            }
        });
        if let Outcome::Tapped { link: got, .. } = out {
            assert_eq!(got.fingerprint, owner.fingerprint());
            reads += 1;
        }
    }
    assert!(reads <= 1, "card gave its link {reads} times in one arming");
}
