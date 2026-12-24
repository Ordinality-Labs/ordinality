const SIG_Q_OFFSET: usize = 4;

// Feature: m4-server-core, Property AT-06/AT-07/AT-13: strict HSS L=1 primitive verification
use pqvcs_server_identity::strict_hss_l1::{
    verify_hss_l1, HssL1Error, HssL1ErrorKind, HssL1PublicKey, HssL1Signature, StrictHssL1Verifier,
    HSS_L1_LEAVES, HSS_L1_LEVELS, HSS_L1_NSPK, HSS_L1_PUBLIC_KEY_LEN, HSS_L1_SIGNATURE_LEN,
    HSS_L1_SIGNATURE_LMS_TYPE_OFFSET, LMOTS_SHA256_N32_W8_TYPE, LMS_SHA256_M32_H15_TYPE,
};

// Positive-vector provenance: NIST ACVP LMS sigVer `internalProjection.json`
// (revision 1.0), group `LMS_SHA256_M32_H15 LMOTS_SHA256_N32_W8`, as
// preserved in OpenSSL commit e6c8110483490de9fcc2ad20411a1a6e224685b6 at
// `test/recipes/30-test_evp_data/evppkey_lms_sigver.txt`.  ACVP carries
// bare LMS objects; the HSS L=1 forms below prepend exactly N(1) to the
// public key and N(0) (`nspk`) to the signature, as required by RFC 8554.
const ACVP_H15W8_PUBLIC_KEY: &str = concat!(
    "000000010000000700000004E2DAFEFFB8C0B7572263C27FC799B1F0C536F491EE5A896E70B265495C7F88E7071E7AB5",
    "51E509C5898F06943C402EAA",
);

const ACVP_H15W8_MESSAGE: &str = concat!(
    "0239711DA105501EB552B5371770D4364E447B62922FACC25974583BDB4AFBD428BA3E28C8A0F2D76C4A183CCCEBA493",
    "280A1A0598147640623ABE94DCBD69CD8F8223BC04FC41694A1377086F0EFC170835F845178A564B7642250A0A3CEAE3",
    "53874BC903ADC9204F3290EE5FEC828744C8D1C7A1BC55DA4B2669CD1D909BDB",
);

const ACVP_H15W8_SIGNATURE: &str = concat!(
    "0000000000000DC3000000046BBCCC4113439D110E395FFCD462E6CF306917AF6A739DE96F336F1B8938DCEE95E49BE0",
    "B5CF4053C5CC9F3AB6F15CF1A1BD9022763C9809AFEB59B7D2534635CFF4F729307F47D269F77FAB14B46042691A1EE9",
    "805EFD1013C9D71A30C6407B0465CC338BA056518FF57DDC1345130EC3E8CA01030FFFB82D9D2668D447837DB98D5B9A",
    "037201B4834AFEF950A3EAEB2A5CCAAF3B84A3C78D133777D7083E2BA47F18A272970EF3A5CBCC4DDFA5E27BA38CD2C4",
    "D97C003B3F07C576F9D55E0EA76EFA27D839A2EF30A65985AB91FDE568F7A0B816953B2EFD713B757F0FDFD4836C8033",
    "2B596B5FBACBBA52383969E0B4D53FC2785435003F00F680A309B4A377940D6249A53535AD9440C5D27A10B072676D63",
    "DDBA19E9E7B814381968FC3A8F2B5E4DD36E4AB0D93EF6216B075DA60261EECF875348FF52D424C4464E54D86713CD34",
    "F27A22EE1F6310A6C3399D3FF38F4F550EC30AB585414514C3FC524D91ABFC8027F91716C98A031AA4FA04648B5D3C57",
    "4BDBCDC01C9E10383CBC326BD193F168A91E56BB53E5B0CCC6404110F5B37C25B3CD9F6FE949A5DA20A3A0C3DAEA4523",
    "200B0F937D44A24CF2CE447063FB4498807A7B0615A3F4B324A4DAC8C2AFE24A6BA93A627B560BBA0B0E5D9E29F8C857",
    "98980B375E7BCF4D2076C727656CBB72EA135BEDA6705BC09E009166F428285D6412B731D0F4AE067306A80F3D18465D",
    "F1F90B802E77365A1D1C7B76E9C28615656A46F5248C892E64AC1DDD452B8733DE7C7B448D8290671AED4BAB45A94295",
    "CCC2E7A8A95B93917E109D158EDE42EDAF0723ECF4E607E379B1517822CBC78148F9535018F98F57C04648A45DABBC9A",
    "608248230ECC55F88FA85BB21C5F6A3F85508E2E5D300BAF4FBAFFA31B6D93A267DCCA24377614EAD7741B42A0531174",
    "3034E2E53F3F012FE66FE3B83B175D1398F6279B6AD45EA297C44BD15B5EEB101691645DCF3DA2B7BB4559B3E154F5AC",
    "981EB849806863226127A35CE7FFFCA07DB44268EAD77051FA415109A7770BCD06C950C403AE27ECC2AC8F6E78CF7030",
    "DB075444536EEB7374CA6C127FB27B9A80D9A69B382CB43835B384A7243F273D5A3BF1C611E9C63902B0933660B0C97D",
    "93F24627BE01E52C84744A95B397B236659532002680D87C56BDFD7D7C7F3B8D3DA27FD7A33854A36AD184B35EB14076",
    "BAAFEBBAED1CD2D991EEEDC4336B587C03CF010400EE64ABBD023F89D2DBF4966DEAB98C624E556F1555C52E84980683",
    "2B5AC689FDB45F874FF1E381D86EE53B67B206F39C58F4FEB224A412A86C15FE926A90D8A9C94AAFD597CDCAB7068594",
    "47A0BE1DFA532A6F042A44BCD02EB08AE7888A9582209B68069AE6874E2A908DF8A360767DB2A24D8B6490B0E152E797",
    "1EFC9D31C8771A7565448B1F746E3A9DEB8B1F113E21C7780E98E29D7CC0CBD4FC541B71B568ED45BD6818C2D2A9EB13",
    "9C120A62D8B7972ED98C5977CCF9503C42154D1FFB0185A86655C3CD48B67185711EED90FB9CC1B27835253EA61B47CF",
    "7AAC818343E4EDED8BE390B530AC7F73F76B567D5B09E84351D09CDE000000079280C71ED7A669EEBA83D2490002B2C3",
    "BFDD1F8D75EE6C64B6714478BB2E9FDAB559447B69478237D1410E8A67E237A83913C5D0E2F3A4F1E72C515D47DE576B",
    "EAF948746B4503E5AE1F532540FF15637D0E06DA3677663891D3E5DF3D9FECC339849872BAFB9705EC2DEAE8BC85AA12",
    "7636788EC9B65ECF089879B33442D95ED54733D48310D638245EAB206A9C5369E635E7E6968DA8736EB1F9D4B84CC5D6",
    "AF8332F5DE422C48578722156FB497DAB879137A2ED3E054CA706E84702CE50D6B0C6AD8E146A8156B9F1717609E5B7D",
    "B37C8FFA920FDB0697CE66EB27823262B94A62A1D4B9C74498078895220F93B3C9EE04AAC9A59DF1C0AA9585CF320B98",
    "0FFE0A87AA7CF7994CF90FC218C10464DF7360EF080157230E34DF8801D9A7D053B2A01FBC603F3995A848FFD794A7E6",
    "34519BD30D61DA5E9492B8CE7A1A97222EEE5D12557882036FA942FC644D2D81B586A900DCBE246CBB95E06B4CD95CA8",
    "30BE331EE67CED423F9D1F88880DF92E8C9D40D311949DEF7062BE2528006130A151CB3C88E995FD2C392E85D9644BAD",
    "7AE3DBF5BB7A7953F8A9A1F67DC008718C9228CA0CE2B9E4A860852F533318EC2220A77A8095F803B6D22D7B7C6AD9E9",
    "FA737152FA62C1EE6C0370F3107FF87CAA854250566A840C64CEE2F875F6E453",
);

// RFC 8554 Appendix F Test Case 1 is independently maintained positive
// material for multi-level HSS using H5 trees.  It is deliberately the
// wrong shape for this primitive: the strict verifier must refuse it rather
// than fall back to L=2 or another LMS height.
const RFC8554_TC1_PUBLIC_KEY: &str = concat!(
    "00000002000000050000000461a5d57d37f5e46bfb7520806b07a1b850650e3b31fe4a773ea29a07f09cf2ea30e579f0",
    "df58ef8e298da0434cb2b878",
);
const RFC8554_TC1_MESSAGE: &str = concat!(
    "54686520706f77657273206e6f742064656c65676174656420746f2074686520556e6974656420537461746573206279",
    "2074686520436f6e737469747574696f6e2c206e6f722070726f6869626974656420627920697420746f207468652053",
    "74617465732c2061726520726573657276656420746f207468652053746174657320726573706563746976656c792c20",
    "6f7220746f207468652070656f706c652e0a",
);
const RFC8554_TC1_SIGNATURE: &str = concat!(
    "000000010000000500000004d32b56671d7eb98833c49b433c272586bc4a1c8a8970528ffa04b966f9426eb9965a25bf",
    "d37f196b9073f3d4a232feb69128ec45146f86292f9dff9610a7bf95a64c7f60f6261a62043f86c70324b7707f5b4a8a",
    "6e19c114c7be866d488778a0e05fd5c6509a6e61d559cf1a77a970de927d60c70d3de31a7fa0100994e162a2582e8ff1",
    "b10cd99d4e8e413ef469559f7d7ed12c838342f9b9c96b83a4943d1681d84b15357ff48ca579f19f5e71f18466f2bbef",
    "4bf660c2518eb20de2f66e3b14784269d7d876f5d35d3fbfc7039a462c716bb9f6891a7f41ad133e9e1f6d9560b960e7",
    "777c52f060492f2d7c660e1471e07e72655562035abc9a701b473ecbc3943c6b9c4f2405a3cb8bf8a691ca51d3f6ad2f",
    "428bab6f3a30f55dd9625563f0a75ee390e385e3ae0b906961ecf41ae073a0590c2eb6204f44831c26dd768c35b167b2",
    "8ce8dc988a3748255230cef99ebf14e730632f27414489808afab1d1e783ed04516de012498682212b07810579b25036",
    "5941bcc98142da13609e9768aaf65de7620dabec29eb82a17fde35af15ad238c73f81bdb8dec2fc0e7f932701099762b",
    "37f43c4a3c20010a3d72e2f606be108d310e639f09ce7286800d9ef8a1a40281cc5a7ea98d2adc7c7400c2fe5a101552",
    "df4e3cccfd0cbf2ddf5dc6779cbbc68fee0c3efe4ec22b83a2caa3e48e0809a0a750b73ccdcf3c79e6580c154f8a58f7",
    "f24335eec5c5eb5e0cf01dcf4439424095fceb077f66ded5bec73b27c5b9f64a2a9af2f07c05e99e5cf80f00252e39db",
    "32f6c19674f190c9fbc506d826857713afd2ca6bb85cd8c107347552f30575a5417816ab4db3f603f2df56fbc413e7d0",
    "acd8bdd81352b2471fc1bc4f1ef296fea1220403466b1afe78b94f7ecf7cc62fb92be14f18c2192384ebceaf8801afdf",
    "947f698ce9c6ceb696ed70e9e87b0144417e8d7baf25eb5f70f09f016fc925b4db048ab8d8cb2a661ce3b57ada67571f",
    "5dd546fc22cb1f97e0ebd1a65926b1234fd04f171cf469c76b884cf3115cce6f792cc84e36da58960c5f1d760f32c12f",
    "aef477e94c92eb75625b6a371efc72d60ca5e908b3a7dd69fef0249150e3eebdfed39cbdc3ce9704882a2072c75e1352",
    "7b7a581a556168783dc1e97545e31865ddc46b3c957835da252bb7328d3ee2062445dfb85ef8c35f8e1f3371af34023c",
    "ef626e0af1e0bc017351aae2ab8f5c612ead0b729a1d059d02bfe18efa971b7300e882360a93b025ff97e9e0eec0f3f3",
    "f13039a17f88b0cf808f488431606cb13f9241f40f44e537d302c64a4f1f4ab949b9feefadcb71ab50ef27d6d6ca8510",
    "f150c85fb525bf25703df7209b6066f09c37280d59128d2f0f637c7d7d7fad4ed1c1ea04e628d221e3d8db77b7c878c9",
    "411cafc5071a34a00f4cf07738912753dfce48f07576f0d4f94f42c6d76f7ce973e9367095ba7e9a3649b7f461d9f9ac",
    "1332a4d1044c96aefee67676401b64457c54d65fef6500c59cdfb69af7b6dddfcb0f086278dd8ad0686078dfb0f3f79c",
    "d893d314168648499898fbc0ced5f95b74e8ff14d735cdea968bee7400000005d8b8112f9200a5e50c4a262165bd342c",
    "d800b8496810bc716277435ac376728d129ac6eda839a6f357b5a04387c5ce97382a78f2a4372917eefcbf93f63bb591",
    "12f5dbe400bd49e4501e859f885bf0736e90a509b30a26bfac8c17b5991c157eb5971115aa39efd8d564a6b90282c316",
    "8af2d30ef89d51bf14654510a12b8a144cca1848cf7da59cc2b3d9d0692dd2a20ba3863480e25b1b85ee860c62bf5136",
    "0000000500000004d2f14ff6346af964569f7d6cb880a1b66c5004917da6eafe4d9ef6c6407b3db0e5485b122d9ebe15",
    "cda93cfec582d7ab0000000a000000040703c491e7558b35011ece3592eaa5da4d918786771233e8353bc4f62323185c",
    "95cae05b899e35dffd717054706209988ebfdf6e37960bb5c38d7657e8bffeef9bc042da4b4525650485c66d0ce19b31",
    "7587c6ba4bffcc428e25d08931e72dfb6a120c5612344258b85efdb7db1db9e1865a73caf96557eb39ed3e3f426933ac",
    "9eeddb03a1d2374af7bf77185577456237f9de2d60113c23f846df26fa942008a698994c0827d90e86d43e0df7f4bfcd",
    "b09b86a373b98288b7094ad81a0185ac100e4f2c5fc38c003c1ab6fea479eb2f5ebe48f584d7159b8ada03586e65ad9c",
    "969f6aecbfe44cf356888a7b15a3ff074f771760b26f9c04884ee1faa329fbf4e61af23aee7fa5d4d9a5dfcf43c4c26c",
    "e8aea2ce8a2990d7ba7b57108b47dabfbeadb2b25b3cacc1ac0cef346cbb90fb044beee4fac2603a442bdf7e507243b7",
    "319c9944b1586e899d431c7f91bcccc8690dbf59b28386b2315f3d36ef2eaa3cf30b2b51f48b71b003dfb08249484201",
    "043f65f5a3ef6bbd61ddfee81aca9ce60081262a00000480dcbc9a3da6fbef5c1c0a55e48a0e729f9184fcb1407c3152",
    "9db268f6fe50032a363c9801306837fafabdf957fd97eafc80dbd165e435d0e2dfd836a28b354023924b6fb7e48bc0b3",
    "ed95eea64c2d402f4d734c8dc26f3ac591825daef01eae3c38e3328d00a77dc657034f287ccb0f0e1c9a7cbdc828f627",
    "205e4737b84b58376551d44c12c3c215c812a0970789c83de51d6ad787271963327f0a5fbb6b5907dec02c9a90934af5",
    "a1c63b72c82653605d1dcce51596b3c2b45696689f2eb382007497557692caac4d57b5de9f5569bc2ad0137fd47fb47e",
    "664fcb6db4971f5b3e07aceda9ac130e9f38182de994cff192ec0e82fd6d4cb7f3fe00812589b7a7ce51544045643301",
    "6b84a59bec6619a1c6c0b37dd1450ed4f2d8b584410ceda8025f5d2d8dd0d2176fc1cf2cc06fa8c82bed4d944e71339e",
    "ce780fd025bd41ec34ebff9d4270a3224e019fcb444474d482fd2dbe75efb20389cc10cd600abb54c47ede93e08c114e",
    "db04117d714dc1d525e11bed8756192f929d15462b939ff3f52f2252da2ed64d8fae88818b1efa2c7b08c8794fb1b214",
    "aa233db3162833141ea4383f1a6f120be1db82ce3630b3429114463157a64e91234d475e2f79cbf05e4db6a9407d72c6",
    "bff7d1198b5c4d6aad2831db61274993715a0182c7dc8089e32c8531deed4f7431c07c02195eba2ef91efb5613c37af7",
    "ae0c066babc69369700e1dd26eddc0d216c781d56e4ce47e3303fa73007ff7b949ef23be2aa4dbf25206fe45c20dd888",
    "395b2526391a724996a44156beac808212858792bf8e74cba49dee5e8812e019da87454bff9e847ed83db07af3137430",
    "82f880a278f682c2bd0ad6887cb59f652e155987d61bbf6a88d36ee93b6072e6656d9ccbaae3d655852e38deb3a2dcf8",
    "058dc9fb6f2ab3d3b3539eb77b248a661091d05eb6e2f297774fe6053598457cc61908318de4b826f0fc86d4bb117d33",
    "e865aa805009cc2918d9c2f840c4da43a703ad9f5b5806163d7161696b5a0adc00000005d5c0d1bebb06048ed6fe2ef2",
    "c6cef305b3ed633941ebc8b3bec9738754cddd60e1920ada52f43d055b5031cee6192520d6a5115514851ce7fd448d4a",
    "39fae2ab2335b525f484e9b40d6a4a969394843bdcf6d14c48e8015e08ab92662c05c6e9f90b65a7a6201689999f32bf",
    "d368e5e3ec9cb70ac7b8399003f175c40885081a09ab3034911fe125631051df0408b3946b0bde790911e8978ba07dd5",
    "6c73e7ee",
);

fn hex_bytes(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vector() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (
        hex_bytes(ACVP_H15W8_PUBLIC_KEY),
        hex_bytes(ACVP_H15W8_MESSAGE),
        hex_bytes(ACVP_H15W8_SIGNATURE),
    )
}

#[test]
fn sp800_208_acvp_exact_parameter_vector_verifies() {
    let (pk, msg, sig) = vector();
    assert_eq!(pk.len(), HSS_L1_PUBLIC_KEY_LEN);
    assert_eq!(sig.len(), HSS_L1_SIGNATURE_LEN);
    verify_hss_l1(&pk, &msg, &sig).expect("ACVP positive vector");

    let public = HssL1PublicKey::decode(&pk).expect("public key decodes");
    let signature = HssL1Signature::decode(&sig).expect("signature decodes");
    assert_eq!(signature.q(), 3_523);
    assert_eq!(public.encode().as_slice(), pk.as_slice());
    StrictHssL1Verifier::new()
        .verify(&public, &msg, &signature)
        .expect("typed verifier");
    signature
        .verify(&public, &msg)
        .expect("signature method verifier");
}

#[test]
fn xdr_type_code_and_length_constants_match_the_fixed_primitive() {
    assert_eq!(HSS_L1_LEVELS, 1);
    assert_eq!(HSS_L1_NSPK, 0);
    assert_eq!(LMS_SHA256_M32_H15_TYPE, 7);
    assert_eq!(LMOTS_SHA256_N32_W8_TYPE, 4);
    assert_eq!(HSS_L1_PUBLIC_KEY_LEN, 60);
    assert_eq!(HSS_L1_SIGNATURE_LEN, 1_616);
    assert_eq!(HSS_L1_SIGNATURE_LMS_TYPE_OFFSET, 1_132);
    assert_eq!(HSS_L1_LEAVES, 32_768);

    // These are the same fixed framing decisions already enforced by the
    // log-key certificate codec before cryptographic verification.
    assert_eq!(
        HSS_L1_SIGNATURE_LEN,
        pqvcs_server_identity::logkeycert_v2::HSS_SIGNATURE_LEN
    );
    assert_eq!(
        HSS_L1_LEAVES,
        pqvcs_server_identity::logkeycert_v2::HSS_LEAVES
    );
    assert_eq!(
        HSS_L1_SIGNATURE_LMS_TYPE_OFFSET,
        pqvcs_server_identity::logkeycert_v2::HSS_LMS_TYPE_OFFSET
    );
}

fn corrupt_type(bytes: &[u8], offset: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[offset + 3] ^= 1;
    out
}

#[test]
fn wrong_type_single_field_negatives_are_rejected() {
    let (pk, msg, sig) = vector();
    for (offset, field) in [(0, "hss.levels"), (4, "lms.type"), (8, "lmots.type")] {
        let bad = corrupt_type(&pk, offset);
        let err = HssL1PublicKey::decode(&bad).expect_err("wrong public-key type");
        assert_eq!(err.kind, HssL1ErrorKind::InvalidType);
        assert_eq!(err.field, field);
        assert_eq!(err.offset, offset);
        assert_eq!(
            verify_hss_l1(&bad, &msg, &sig).unwrap_err().kind,
            HssL1ErrorKind::InvalidType
        );
    }
    for (offset, field) in [
        (0, "hss.nspk"),
        (8, "lmots.type"),
        (HSS_L1_SIGNATURE_LMS_TYPE_OFFSET, "lms.type"),
    ] {
        let bad = corrupt_type(&sig, offset);
        let err = HssL1Signature::decode(&bad).expect_err("wrong signature type");
        assert_eq!(err.kind, HssL1ErrorKind::InvalidType);
        assert_eq!(err.field, field);
        assert_eq!(err.offset, offset);
        assert_eq!(
            verify_hss_l1(&pk, &msg, &bad).unwrap_err().kind,
            HssL1ErrorKind::InvalidType
        );
    }
}

#[test]
fn out_of_range_q_is_rejected_before_cryptographic_work() {
    let (pk, msg, mut sig) = vector();
    for q in [HSS_L1_LEAVES, u32::MAX] {
        sig[SIG_Q_OFFSET..8].copy_from_slice(&q.to_be_bytes());
        let err = HssL1Signature::decode(&sig).expect_err("out-of-range q");
        assert_eq!(err.kind, HssL1ErrorKind::LeafIndexOutOfRange);
        assert_eq!(err.field, "hss.q");
        assert_eq!(err.offset, SIG_Q_OFFSET);
        assert_eq!(
            verify_hss_l1(&pk, &msg, &sig).unwrap_err().kind,
            HssL1ErrorKind::LeafIndexOutOfRange
        );
    }
}

#[test]
fn trailing_bytes_and_truncation_are_strictly_rejected() {
    let (pk, msg, sig) = vector();
    for extra in [1, 17] {
        let mut long_pk = pk.clone();
        long_pk.extend(vec![0; extra]);
        let err = HssL1PublicKey::decode(&long_pk).expect_err("public-key trailing");
        assert_eq!(err.kind, HssL1ErrorKind::TrailingBytes);
        assert_eq!(err.offset, HSS_L1_PUBLIC_KEY_LEN);

        let mut long_sig = sig.clone();
        long_sig.extend(vec![0; extra]);
        let err = HssL1Signature::decode(&long_sig).expect_err("signature trailing");
        assert_eq!(err.kind, HssL1ErrorKind::TrailingBytes);
        assert_eq!(err.offset, HSS_L1_SIGNATURE_LEN);
        assert_eq!(
            verify_hss_l1(&pk, &msg, &long_sig).unwrap_err().kind,
            HssL1ErrorKind::TrailingBytes
        );
    }
    for len in 0..HSS_L1_PUBLIC_KEY_LEN {
        assert_eq!(
            HssL1PublicKey::decode(&pk[..len]).unwrap_err().kind,
            HssL1ErrorKind::Truncated
        );
    }
    for len in 0..HSS_L1_SIGNATURE_LEN {
        assert_eq!(
            HssL1Signature::decode(&sig[..len]).unwrap_err().kind,
            HssL1ErrorKind::Truncated
        );
    }

    let mut long_pk = pk.clone();
    long_pk.push(0);
    assert_eq!(
        verify_hss_l1(&long_pk, &msg, &sig).unwrap_err().kind,
        HssL1ErrorKind::TrailingBytes
    );
}

#[test]
fn single_bit_flips_in_message_key_and_signature_fail_verification() {
    let (pk, msg, sig) = vector();

    let mut bad_root = pk.clone();
    bad_root[28] ^= 1;
    assert_eq!(
        verify_hss_l1(&bad_root, &msg, &sig).unwrap_err().kind,
        HssL1ErrorKind::SignatureMismatch
    );

    let mut bad_chain = sig.clone();
    bad_chain[44] ^= 1;
    assert_eq!(
        verify_hss_l1(&pk, &msg, &bad_chain).unwrap_err().kind,
        HssL1ErrorKind::SignatureMismatch
    );

    let mut bad_path = sig.clone();
    bad_path[1_136] ^= 1;
    assert_eq!(
        verify_hss_l1(&pk, &msg, &bad_path).unwrap_err().kind,
        HssL1ErrorKind::SignatureMismatch
    );

    let mut wrong_msg = msg.clone();
    wrong_msg[0] ^= 1;
    assert_eq!(
        verify_hss_l1(&pk, &wrong_msg, &sig).unwrap_err().kind,
        HssL1ErrorKind::SignatureMismatch
    );
    assert_eq!(
        verify_hss_l1(&pk, b"", &sig).unwrap_err().kind,
        HssL1ErrorKind::SignatureMismatch
    );

    let mut bad_randomizer = sig.clone();
    bad_randomizer[12] ^= 1;
    assert_eq!(
        verify_hss_l1(&pk, &msg, &bad_randomizer).unwrap_err().kind,
        HssL1ErrorKind::SignatureMismatch
    );

    // A q mutation that remains in range is not a parse error; it must
    // instead fail cryptographically because every tree node changes.
    let mut bad_q = sig.clone();
    bad_q[7] ^= 1;
    assert!(HssL1Signature::decode(&bad_q).is_ok());
    assert_eq!(
        verify_hss_l1(&pk, &msg, &bad_q).unwrap_err().kind,
        HssL1ErrorKind::SignatureMismatch
    );
}

#[test]
fn rfc8554_multi_level_vector_is_rejected_without_fallback() {
    let pk = hex_bytes(RFC8554_TC1_PUBLIC_KEY);
    let msg = hex_bytes(RFC8554_TC1_MESSAGE);
    let sig = hex_bytes(RFC8554_TC1_SIGNATURE);
    assert_eq!(pk.len(), HSS_L1_PUBLIC_KEY_LEN);
    assert!(sig.len() > HSS_L1_SIGNATURE_LEN);

    // The public key is exactly the fixed width but starts with levels=2.
    let err = HssL1PublicKey::decode(&pk).expect_err("RFC L=2 public key");
    assert_eq!(err.kind, HssL1ErrorKind::InvalidType);
    assert_eq!(err.field, "hss.levels");

    // The full RFC L=2 signature is not a strict fixed-width L=1 object.  A
    // strict prefix is additionally refused at nspk=1 rather than partially
    // consumed as a lower parameter set.
    assert_eq!(
        HssL1Signature::decode(&sig).unwrap_err().kind,
        HssL1ErrorKind::TrailingBytes
    );
    let strict_prefix = &sig[..HSS_L1_SIGNATURE_LEN];
    let err = HssL1Signature::decode(strict_prefix).expect_err("RFC nspk=1 prefix");
    assert_eq!(err.kind, HssL1ErrorKind::InvalidType);
    assert_eq!(err.field, "hss.nspk");
    assert!(verify_hss_l1(&pk, &msg, &sig).is_err());
}

#[test]
fn error_display_and_codes_are_stable() {
    let err = hss_err(HssL1ErrorKind::TrailingBytes, "trailing", 60);
    assert_eq!(err.code(), "ERR_HSS_L1_TRAILING_BYTES");
    assert_eq!(
        err.to_string(),
        "ERR_HSS_L1_TRAILING_BYTES in trailing at byte 60"
    );
}

fn hss_err(kind: HssL1ErrorKind, field: &'static str, offset: usize) -> HssL1Error {
    HssL1Error {
        kind,
        offset,
        field,
    }
}
