use super::*;

fn request() -> UpdateRequest {
    UpdateRequest {
        schema_version: 1,
        pair_id: "1".repeat(64),
        authority_epoch: "2".repeat(64),
        transaction_id: "3".repeat(64),
        challenge: "4".repeat(64),
        previous: Release {
            manifest: "5".repeat(64),
            catalog: "6".repeat(64),
        },
        candidate: Release {
            manifest: "7".repeat(64),
            catalog: "6".repeat(64),
        },
    }
}

#[test]
fn request_binds_the_paired_signer_and_both_release_identities() {
    let android = SigningKey::from_bytes(&[8; 32]);
    let foreign = SigningKey::from_bytes(&[9; 32]);
    let request = request();
    let mut envelope = request.sign(&android).unwrap();
    assert_eq!(
        UpdateRequest::verify(&envelope, &android.verifying_key()).unwrap(),
        request
    );
    assert!(UpdateRequest::verify(&envelope, &foreign.verifying_key()).is_err());
    envelope[25] ^= 1;
    assert!(UpdateRequest::verify(&envelope, &android.verifying_key()).is_err());
}

#[test]
fn exact_reapply_cannot_substitute_a_catalog() {
    let android = SigningKey::from_bytes(&[8; 32]);
    let mut request = request();
    request.candidate = request.previous.clone();
    let envelope = request.sign(&android).unwrap();
    assert_eq!(
        UpdateRequest::verify(&envelope, &android.verifying_key()).unwrap(),
        request
    );
    request.candidate.catalog = "e".repeat(64);
    assert!(request.sign(&android).is_err());
}

#[test]
fn active_receipt_requires_a_new_boot_and_the_exact_request() {
    let qnx = SigningKey::from_bytes(&[9; 32]);
    let request = request();
    let mut receipt = UpdateReceipt {
        schema_version: 1,
        request: request.clone(),
        previous_boot: "a".repeat(64),
        boot: "a".repeat(64),
        daemon_epoch: None,
    };
    let committed = receipt.sign(&qnx).unwrap();
    assert!(
        !UpdateReceipt::verify(&committed, &qnx.verifying_key(), &request)
            .unwrap()
            .active()
    );
    receipt.daemon_epoch = Some("b".repeat(64));
    assert!(receipt.sign(&qnx).is_err());
    receipt.boot = "c".repeat(64);
    let active = receipt.sign(&qnx).unwrap();
    assert!(
        UpdateReceipt::verify(&active, &qnx.verifying_key(), &request)
            .unwrap()
            .active()
    );
    for mismatch in [
        UpdateRequest {
            pair_id: "d".repeat(64),
            ..request.clone()
        },
        UpdateRequest {
            authority_epoch: "d".repeat(64),
            ..request.clone()
        },
        UpdateRequest {
            transaction_id: "d".repeat(64),
            ..request.clone()
        },
        UpdateRequest {
            challenge: "d".repeat(64),
            ..request.clone()
        },
        UpdateRequest {
            previous: Release {
                manifest: "d".repeat(64),
                ..request.previous.clone()
            },
            ..request.clone()
        },
        UpdateRequest {
            candidate: Release {
                catalog: "d".repeat(64),
                ..request.candidate.clone()
            },
            ..request.clone()
        },
    ] {
        assert!(UpdateReceipt::verify(&active, &qnx.verifying_key(), &mismatch).is_err());
    }
    assert!(UpdateRequest::verify(&active, &qnx.verifying_key()).is_err());
}
