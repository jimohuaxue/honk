use base64::Engine as _;
use honk_config::{node::Node, subscription::Subscription};
use honk_core::subscription::parse_subscription_content;
use serde_json::json;

#[test]
fn anytls_reality_imports_keep_peer_identity_and_skip_invalid_neighbors() {
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([2; 32]);
    let sing = json!({
        "type": "anytls", "server": "peer.example", "server_port": 443,
        "tag": "ok", "password": "pw",
        "tls": { "enabled": true, "server_name": "mask.example",
            "reality": {"enabled": true, "public_key": key, "short_id": "aa11"} }
    });
    let clash = json!({
        "type": "anytls", "server": "peer.example", "port": 443,
        "name": "ok", "password": "pw", "sni": "mask.example",
        "reality-opts": {"public-key": key, "short-id": "aa11"}
    });
    let mut missing = sing.clone();
    missing["tag"] = json!("missing");
    missing["tls"]["reality"]["public_key"] = json!("");
    let mut conflict = clash.clone();
    conflict["name"] = json!("conflict");
    conflict["tls"] = json!(false);
    let mut disabled = sing.clone();
    disabled["tag"] = json!("disabled");
    disabled["tls"]["reality"]["enabled"] = json!(false);
    let mut inactive = clash.clone();
    inactive["name"] = json!("inactive");
    inactive["reality-opts"]["enabled"] = json!(false);
    let canonical = Node::from_share_link(&format!(
        "anytls://pw@peer.example:443?sni=mask.example&security=reality&pbk={key}&sid=aa11#ok"
    ))
    .unwrap();
    for body in [
        json!({"outbounds":[sing, missing, disabled]}),
        json!({"proxies":[clash, conflict, inactive]}),
    ] {
        let nodes =
            parse_subscription_content(&Subscription::default(), &body.to_string()).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "ok");
        assert_eq!(nodes[0].id, canonical.id);
        assert_eq!(nodes[0].tls(), canonical.tls());
    }
}

#[test]
fn ordinary_anytls_ignores_empty_or_disabled_clash_reality_options() {
    let ordinary = Node::from_share_link("anytls://pw@peer.example:443#ok").unwrap();
    for opts in [json!({}), json!({"enabled": false})] {
        let body = json!({"proxies": [{
            "type": "anytls", "server": "peer.example", "port": 443,
            "name": "ok", "password": "pw", "reality-opts": opts
        }]});
        let nodes =
            parse_subscription_content(&Subscription::default(), &body.to_string()).unwrap();
        assert_eq!(nodes.len(), 1, "reality-opts: {opts}");
        assert_eq!(nodes[0].id, ordinary.id);
        assert_eq!(nodes[0].tls(), ordinary.tls());
    }
}
