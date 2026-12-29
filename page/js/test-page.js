// The self-test page (test.html): runs the page's protocol suite in this
// browser against a trimmed copy of the crate's vectors, and writes the
// results into #out.
//
// Trimmed vectors (see vectors/v2.json — that file is the source of
// truth; these copies are pinned so the page needs nothing but its own
// files).
// Both cases are needed: the request case exercises opening what the
// CLI sealed, the response case provides the approver's own key ids
// and the request's one-time response key. `recipient_pub` on the
// first is the approver's own public key (the sibling's
// sender_pin.enc_pub).
const vector = {
  "name": "approval_request_unlock",
  "envelope_base64url": "UExBUAIDAbIAeyJ2IjoyLCJ0IjozLCJuIjoiYTIyNDI3MjI2Mzc3Y2M4NjdkNTFhZDNmMTMwYWYwOGEiLCJ0cyI6MTc2MDAwMDAwMCwiZXhwIjoxNzYwMDAwMzAwLCJza2lkIjoiOGFlZDgyNmRiNmM4NmEyYSIsInJraWQiOiJjY2M0NWJkNTQwMTk2ZWMzIiwicmlkIjoiZDEzNDUxZGU3MTYwZWZhMmIyMzA3NmZkNzgyZGU5NjcifUEABAmETC0F2QdSOLf07BWMbLaBLLRiSexWYfc_meeNIgRfWVURRS4kaSkb6YEIXOSNjgd8Y2OR8DCkP-aHEnD-KSONAQAAUqgczXUgad8_U3eL2ae_xCkc4oobGD6QiOOw5AglCd5LmawnSH5SaTgTXUvODsKbgVtHspdcUArCa93J0KEi3PfLyt6LV2bcOBIFx0i0q8p5TDaW1Tvy4WhpSeGU4HmIgkzmUip5GhO6FRaDD976gf4NODE5TQUxgSjAdlmf9okwEsu0qYCGiGtUrcKP5Ky47JnHv60RCMOvZR_TYAbsjpyrmheWQQRQrb7YWLcBcLn1Rr3b2dfpYZVUkYfuyeBqqW6dWAV9YrgH8phgspgB8OUFK8Hxd4_YPV4jRwvrPVDfDltaENGs1n_wr7e-p6LHMGOpKHMVbg2JxevJSAzLdFt8sqIvauDQEjPuxy0LFKjSFF03YfHT1qf6rOGl1tS3yLpDF_BO7zShko7Rn51VdVAwhMtNEI7aoeN9vkw44DzTs7PIVjuJY4apDiUMOxkViBtNVf-2P1QrOrmOW3tguAaMrq_iXeXN06BKEuqm2TN-XsfDK1QClrRNmrq6Ba29B0pgeRzV7U_gmsRDs0cAMEUCIH_O1TG-ZBeiVortRBblE-iRILGmmNK-PdmwlJlV9jNcAiEA2EMIQHL0a4IRQnQS8w5Fa6v2CKy0N3lDvki6nVIH3JM",
  "expected_header": {
    "exp": 1760000300,
    "rkid": "ccc45bd540196ec3",
    "skid": "8aed826db6c86a2a",
    "t": 3,
    "ts": 1760000000,
    "v": 2
  },
  "body": {
    "challenge": "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
    "operation": {
      "kind": "unlock"
    },
    "requester": "anssi@macbook-pro",
    "response_key": "045053ec63fe42dfcfbf06f14b73f59594b18c7e5e13b64a584111db835cb368343954a2c5257b47bdea622fe3d1bd79c21ead57165794f14df17640a0749c80fd",
    "scope": {
      "kind": "once"
    },
    "type": "approval_request",
    "vault_id": "default",
    "vault_name": "Main"
  },
  "recipient": {
    "enc_secret": "1fbec814b18b1d4c3eaa7cec41007e04bf0a98453b06ec7582aa29882c52eb7e",
    "sig_secret": "3332b4635812333125e8b5ae3d8e7e4599a0df8274e488fc58e06320e32f28cb"
  },
  "sender_pin": {
    "enc_pub": "0499a755d30983291c44d918603c0fd971f88272866cc3f7d983a27bca8b4979c51f87b3a69cb9d438891397915a9037b8340044d727fe7bf4c294e79c365e781d",
    "label": "macbook-pro",
    "paired_at": 1760000000,
    "sig_pub": "0493b91141d8e52e9f38437130365d6fcc690d1d28d2955ca69a865a04fe2eab533dff2ff3ae3a6e50078cd379babe42fa3c075add6c7c8d01015352ce45fd0d69"
  },
  "response_key": {
    "kid": "41d4a8fb63957586",
    "public": "045053ec63fe42dfcfbf06f14b73f59594b18c7e5e13b64a584111db835cb368343954a2c5257b47bdea622fe3d1bd79c21ead57165794f14df17640a0749c80fd",
    "secret": "6dd9c4a53ea15f18447b08fb96a13c5ab7dc7d24067b102fcbaaf7b39ca52e6d"
  },
  "now": 1760000000,
  "recipient_pub": "043cf509826fd9bcb398c0f3278c4d5d930c3b1c11624693c9b27748f7967052da7d86f1bca861c839fede8a22980da8bfa45fde7376190a1b57da72d76cdceaf4"
};
const sibling = {
  "name": "approval_response_with_secret",
  "envelope_base64url": "UExBUAIEAbIAeyJ2IjoyLCJ0Ijo0LCJuIjoiZWE5ZjExZjhkZmIwY2EwOGE4ODEwZjllYTM5YzNhNmEiLCJ0cyI6MTc2MDAwMDAwMCwiZXhwIjoxNzYwMDAwMzAwLCJza2lkIjoiY2NjNDViZDU0MDE5NmVjMyIsInJraWQiOiI0MWQ0YThmYjYzOTU3NTg2IiwicmlkIjoiZDEzNDUxZGU3MTYwZWZhMmIyMzA3NmZkNzgyZGU5NjcifUEABHqT3bk0oKOrtOY8HMuWHB5g25q5MW-6oBOKXTcdKONuYNxY8ckYRmj5e1Ye9feDAbd4BQZm-Y7217MtgDz2CB-cAAAAYrq57tqM1NBQCYImRutR29s3mZipzQ1OaqtK5HFZoVXt9SUyU1_2L4rYyhmRwPbQnNW2cAoNo8K-q4AppZ7zUdjO_l8ES0gqQ9V7nxDSUvVZDxQ4ot5cqETvQYt1PaR0M1dciZYpXEJ8aq0vXa5mhwwEkhDIxNYp95aeR7zldsCAu9945k_0tJIyRWI0BuQv-L_pdXdIgWH9WaumRwAwRQIhAMfomm-3CSLqYAfmumDXND8BBK29PxeDf42NyrF-gtWLAiBx4u-g0ScX0-s8V598UCHKggcl1q8hbk_gVcsaCPyZUQ",
  "expected_header": {
    "exp": 1760000300,
    "rid": "d13451de7160efa2b23076fd782de967",
    "rkid": "41d4a8fb63957586",
    "skid": "ccc45bd540196ec3",
    "t": 4,
    "ts": 1760000000,
    "v": 2
  },
  "body": {
    "decision": "Allow",
    "response": "7777777777777777777777777777777777777777",
    "scope": {
      "kind": "timed",
      "seconds": 300
    },
    "type": "approval_response"
  },
  "request": {
    "exp": 1760000300,
    "rid": "d13451de7160efa2b23076fd782de967",
    "ts": 1760000000
  },
  "response_key": {
    "kid": "41d4a8fb63957586",
    "public": "045053ec63fe42dfcfbf06f14b73f59594b18c7e5e13b64a584111db835cb368343954a2c5257b47bdea622fe3d1bd79c21ead57165794f14df17640a0749c80fd",
    "secret": "6dd9c4a53ea15f18447b08fb96a13c5ab7dc7d24067b102fcbaaf7b39ca52e6d"
  },
  "requester": {
    "enc_secret": "611830d3641a68f94a690dcc25d1f4b0dac948325ac18f6dd32564371735f32c",
    "sig_secret": "54743dc5e24d2a413b159584c1226df6eccfc4caa8cd7b63c7cb56ff66cd60b5"
  },
  "sender": {
    "enc_secret": "1fbec814b18b1d4c3eaa7cec41007e04bf0a98453b06ec7582aa29882c52eb7e",
    "sig_secret": "3332b4635812333125e8b5ae3d8e7e4599a0df8274e488fc58e06320e32f28cb"
  },
  "sender_pin": {
    "enc_pub": "043cf509826fd9bcb398c0f3278c4d5d930c3b1c11624693c9b27748f7967052da7d86f1bca861c839fede8a22980da8bfa45fde7376190a1b57da72d76cdceaf4",
    "label": "anssi-iphone",
    "paired_at": 1760000000,
    "sig_pub": "0435af7147f6aa29b0a55eaa8f36e643e879ee25dc5d85b71075336594f805d15e036bea6376800727f945d278a9c0c51725b25b3fc0ec047be9991c306b24622e"
  },
  "now": 1760000000
};

const { runTests, setVectors } = await import("./tests.js");
setVectors({ cases: [vector, sibling] });
const { passed, failed, results } = await runTests();
const out = document.getElementById("out");
out.textContent = results
  .map((r) => (r.ok ? `ok   ${r.name}` : `FAIL ${r.name}\n     ${r.error}`))
  .join("\n") + `\n\n${passed} passed, ${failed} failed`;
out.style.color = failed ? "#b3261e" : "#1a7f37";
