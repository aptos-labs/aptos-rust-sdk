//! Compiles and runs the bindings that `aptos_contract_file!` and `ModuleGenerator`
//! produce for `tests/bindings/abi.json`, which covers every mapped Move type,
//! parameters without distinguishing names, keywords, and foreign structs.

use aptos_sdk::codegen::{GeneratorConfig, ModuleGenerator};
use aptos_sdk::transaction::{MoveU256, TransactionPayload};
use aptos_sdk::types::{AccountAddress, TypeTag};
use aptos_sdk::{Aptos, AptosConfig, aptos_bcs};
use serde_json::json;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};

#[allow(clippy::too_many_arguments)] // `quote` takes one of each type
mod from_macro {
    aptos_sdk_macros::aptos_contract_file!("tests/bindings/abi.json", KitchenSink);
}

// The output of `ModuleGenerator`, kept up to date by `generated_module_is_current`.
#[rustfmt::skip]
#[allow(unreachable_pub, clippy::all, clippy::pedantic)]
#[path = "bindings/generated.rs"]
mod generated;

/// Set `UPDATE_GENERATED=1` to write the file.
#[test]
fn generated_module_is_current() {
    let abi = serde_json::from_str(include_str!("bindings/abi.json")).unwrap();
    let code = ModuleGenerator::new(&abi, GeneratorConfig::default())
        .generate()
        .unwrap();
    if std::env::var_os("UPDATE_GENERATED").is_some() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bindings/generated.rs");
        std::fs::write(path, &code).unwrap();
        return;
    }
    assert_eq!(code, include_str!("bindings/generated.rs"));
}

fn args(payload: TransactionPayload) -> Vec<Vec<u8>> {
    match payload {
        TransactionPayload::EntryFunction(entry) => entry.args,
        other => panic!("unexpected payload: {other:?}"),
    }
}

fn bcs(value: &impl serde::Serialize) -> Vec<u8> {
    aptos_bcs::to_bytes(value).unwrap()
}

#[test]
fn entry_function_arguments() {
    let contract = from_macro::KitchenSink::new();
    let (one, two) = (AccountAddress::ONE, AccountAddress::THREE);
    let type_args = vec![TypeTag::U64];

    let expected = vec![bcs(&1u64), bcs(&2u64), bcs(&one), bcs(&two)];
    let payload = contract.swap(1, 2, one, two, type_args.clone()).unwrap();
    assert_eq!(args(payload), expected);
    let payload = generated::swap(1, 2, one, two, type_args).unwrap();
    assert_eq!(args(payload), expected);

    // `Option` is 0, or 1 and the value.
    let mut object = vec![1];
    object.extend(bcs(&one));
    let expected = vec![vec![1, 2, b'h', b'i'], object, vec![1, 2, 7, 8]];
    let (name, object, data) = (Some("hi".to_string()), Some(one), vec![vec![7, 8]]);
    let payload = contract
        .set_name(name.clone(), object, data.clone())
        .unwrap();
    assert_eq!(args(payload), expected);
    let payload = generated::set_name(name, object, data).unwrap();
    assert_eq!(args(payload), expected);
}

async fn view_server(response: ResponseTemplate) -> (MockServer, Aptos) {
    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(response)
        .mount(&server)
        .await;
    let url = format!("{}/v1", server.uri());
    let config = AptosConfig::custom(&url).unwrap().without_retry();
    (server, Aptos::new(config).unwrap())
}

#[tokio::test]
async fn view_function_json_arguments() {
    let (server, aptos) =
        view_server(ResponseTemplate::new(200).set_body_json(json!(["5", {"vec": []}]))).await;

    macro_rules! call {
        ($($path:tt)*) => {
            $($path)*(
                &aptos,
                true,
                1,
                2,
                3,
                4,
                5,
                MoveU256::from_u128(6),
                AccountAddress::ONE,
                "text".to_string(),
                vec![1, 2],
                vec![7, 8],
                vec![vec![1], vec![]],
                vec![true],
                AccountAddress::ONE,
                vec![AccountAddress::ONE],
                Some(9),
                None,
            )
            .await
            .unwrap()
        };
    }
    call!(from_macro::KitchenSink::new().view_quote_json);
    call!(generated::view_quote);

    // The shapes the mainnet fullnode accepts.
    let expected = json!([
        true, 1, 2, 3, "4", "5", "6", "0x1", "text", "0102", ["7", "8"], ["01", ""], [true],
        AccountAddress::ONE, [{"inner": "0x1"}], {"vec": ["9"]}, {"vec": []}
    ]);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests {
        let body: serde_json::Value = request.body_json().unwrap();
        assert_eq!(body["function"], "0xabc::kitchen_sink::quote");
        assert_eq!(body["arguments"], expected);
    }
}

#[tokio::test]
async fn view_function_bcs_results() {
    // Two values: a u64 and an `Option<String>`.
    let mut response = vec![2];
    response.extend(bcs(&(5u64, Some("hi"))));
    let (_server, aptos) =
        view_server(ResponseTemplate::new(200).set_body_raw(response, "application/x-bcs")).await;

    let result = from_macro::KitchenSink::new()
        .view_quote(
            &aptos,
            true,
            1,
            2,
            3,
            4,
            5,
            MoveU256::from_u128(6),
            AccountAddress::ONE,
            "text".to_string(),
            vec![],
            vec![],
            vec![],
            vec![],
            AccountAddress::ONE,
            vec![],
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(result, (5, Some("hi".to_string())));
}

#[test]
fn events_and_resources_from_api_json() {
    let event = json!({
        "sender": "0x1",
        "amount_in": "42",
        "amount_out": "43",
        "memo": "0x0102",
        "referrer": {"vec": ["bob"]}
    });
    let parsed = generated::parse_event("0xabc::kitchen_sink::SwapEvent", event.clone()).unwrap();
    let generated::ModuleEvent::SwapEvent(parsed) = parsed else {
        panic!("unexpected event: {parsed:?}");
    };
    assert_eq!(parsed.sender, AccountAddress::ONE);
    assert_eq!(parsed.amount_in, 42);
    assert_eq!(parsed.amount_out, MoveU256::from_u128(43));
    assert_eq!(parsed.memo, [1, 2]);
    assert_eq!(parsed.referrer.as_deref(), Some("bob"));

    let from_macro: from_macro::SwapEvent = serde_json::from_value(event.clone()).unwrap();
    assert_eq!(from_macro.amount_in, 42);
    assert_eq!(bcs(&from_macro), bcs(&parsed));

    let pool = json!({
        "reserves": ["1", "2"],
        "limits": {"maximum": {"vec": ["3"]}},
        "history": [event],
        "fees": {"value": "4"},
        "type": 5,
        "ref": {"self": "0x1"}
    });
    let parsed: generated::Pool = serde_json::from_value(pool.clone()).unwrap();
    assert_eq!(parsed.reserves, [1, 2]);
    assert_eq!(parsed.limits.maximum, Some(3));
    assert_eq!(parsed.history[0].amount_in, 42);
    assert_eq!(parsed.fees, json!({"value": "4"}));
    assert_eq!(parsed.r#type, 5);

    let from_macro: from_macro::Pool = serde_json::from_value(pool).unwrap();
    assert_eq!(from_macro.reserves, [1, 2]);
}
