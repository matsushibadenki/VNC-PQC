use serde_json::Value;
use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, KeyExport};

#[test]
fn xwing_appendix_c() {
    let corpus = include_str!("../../swift/Tests/PQCKitTests/XWing/test-vectors.json");
    let vectors: [Value; 3] = serde_json::from_str(corpus).unwrap();
    for (index, vector) in vectors.iter().enumerate() {
        let bytes = |key: &str| hex::decode(vector[key].as_str().unwrap()).unwrap();
        let seed: [u8; 32] = bytes("seed").try_into().unwrap();
        let private = DecapsulationKey::from(seed);
        let public = private.encapsulation_key();
        assert_eq!(private.as_bytes().as_slice(), bytes("sk"), "sk {index}");
        assert_eq!(public.to_bytes().as_slice(), bytes("pk"), "pk {index}");

        // Appendix C supplies the 64 bytes of test randomness for encapsulation.
        let coins: [u8; 64] = bytes("eseed").try_into().unwrap();
        let (ct, ss) = public.encapsulate_deterministic(&coins.into());
        let expected_ct = bytes("ct");
        let expected_ss = bytes("ss");
        assert_eq!(ct.as_slice(), expected_ct, "ct {index}");
        assert_eq!(ss.as_slice(), expected_ss, "ss {index}");
        let recovered = private.decapsulate_slice(&expected_ct).unwrap();
        assert_eq!(recovered.as_slice(), expected_ss, "decapsulation {index}");
    }
}
