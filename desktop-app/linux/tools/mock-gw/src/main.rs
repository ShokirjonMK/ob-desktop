//! DEV/TEST ONLY. `ob-mock-gw [--listen 127.0.0.1:9000] [--trust-ca file.pem]... [--allow-mfr IBM] [--allow-vm] [--hb 5]
//!  [--min-version 0.1.0] [--blocked 0.0.9] [--block-on SIGNAL]... [--reg-refuse N] [--latest X.Y.Z] [--print-keys] [--tcg-fixture clean|pcr0|ovmf FILE]`
//! `--reg-refuse N`: the first N register/begin calls answer 409 quote_replay. `POST /mock/ws-down?status=502` / `/mock/ws-up`: WS upgrade fails / works.
//! `--block-on preload` = test tamper policy: that signal blocks voting (hb_ack.vote_block, intent 403 tamper_blocked).
//! Default = STRICT like production: allowlist of manufacturers IFX STM NTC INTC AMD, no trusted CA unless given (so a software
//! TPM is rejected with tpm_untrusted), VMs rejected (vm_detected).
use ob_mock_gw::server::{serve, Mock, Opts};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut listen = "127.0.0.1:9000".to_string();
    let mut opts = Opts {
        trusted_cas: vec![],
        manufacturers: ["IFX", "STM", "NTC", "INTC", "AMD"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        allow_vm: false,
        hb_s: 5,
        min_version: "0.1.0".into(),
        blocked_versions: vec![],
        block_on: vec![],
        reg_refuse: 0,
        latest: String::new(),
        ws_down: 0,
        update: None,
    };
    let mut print = false;
    let mut i = 0;
    while i < args.len() {
        let v = args.get(i + 1).cloned().unwrap_or_default();
        match args[i].as_str() {
            "--listen" => {
                listen = v;
                i += 1;
            }
            "--trust-ca" => {
                if let Some(der) = std::fs::read_to_string(&v)
                    .ok()
                    .and_then(|p| ob_mock_gw::pem_to_der(&p))
                {
                    opts.trusted_cas.push(der);
                }
                i += 1;
            }
            "--allow-mfr" => {
                opts.manufacturers.push(v);
                i += 1;
            }
            "--allow-vm" => opts.allow_vm = true,
            "--hb" => {
                opts.hb_s = v.parse().unwrap_or(5);
                i += 1;
            }
            "--min-version" => {
                opts.min_version = v;
                i += 1;
            }
            "--blocked" => {
                opts.blocked_versions.push(v);
                i += 1;
            }
            "--block-on" => {
                opts.block_on.push(v);
                i += 1;
            }
            "--reg-refuse" => {
                opts.reg_refuse = v.parse().unwrap_or(0);
                i += 1;
            }
            "--ws-down" => {
                opts.ws_down = v.parse().unwrap_or(502);
                i += 1;
            }
            "--latest" => {
                opts.latest = v;
                i += 1;
            }
            // 1.0.10 automatic update: offer this package (--update-file F --update-version X.Y.Z --update-signer FPR [--update-halted] [--update-bad-sha])
            "--update-file" => {
                opts.update.get_or_insert_with(Default::default).file = v.into();
                i += 1;
            }
            "--update-version" => {
                opts.update.get_or_insert_with(Default::default).version = v;
                i += 1;
            }
            "--update-signer" => {
                opts.update
                    .get_or_insert_with(Default::default)
                    .signers
                    .push(v);
                i += 1;
            }
            "--update-halted" => opts.update.get_or_insert_with(Default::default).halted = true,
            "--update-bad-sha" => opts.update.get_or_insert_with(Default::default).bad_sha = true,
            "--print-keys" => print = true,
            // E2E fixture: `--tcg-fixture clean|pcr0|ovmf FILE` writes a synthetic TCG log and exits
            "--tcg-fixture" => {
                let out = args.get(i + 2).cloned().unwrap_or_default();
                if std::fs::write(&out, ob_mock_gw::tcg_fixture(&v)).is_err() {
                    eprintln!("cannot write {out}");
                    std::process::exit(1);
                }
                return;
            }
            other => {
                eprintln!("unknown arg {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let m = Mock::new(opts);
    if print {
        let (s, r) = m.public_keys();
        println!("{{\"server_key\":\"{s}\",\"release_key\":\"{r}\"}}");
        return;
    }
    if let Err(e) = serve(m, &listen).await {
        eprintln!("mock: {e}");
        std::process::exit(1);
    }
}
