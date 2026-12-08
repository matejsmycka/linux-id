# End-to-end tests

These tests start the built `linux-id` binary and talk to it through the kernel (`/dev/uhid`, `/dev/hidraw*`).
The client is [python-fido2](https://github.com/Yubico/python-fido2). It verifies each signature as a website does.

## Layout

| Path | Contents |
|---|---|
| `run.sh` | Builds the binary and runs the tests. |
| `tests/` | One test file for each protocol layer: CTAP2, U2F, CTAPHID, TPM. |
| `harness/` | Python support code: the `linux-id` process, CTAP2 and U2F ceremonies, raw HID access. |
| `tools/` | Shell tools: the fake pinentry, the swtpm starter, a stand-alone test instance. |

Each test gets a new `linux-id` process with a temporary `HOME`.
The fake pinentry answers all prompts, thus no test needs a person.

## Before you start

1. Install the Python packages: `pip install -r e2e/requirements.txt`
2. Make sure that the `uhid` kernel module is loaded: `sudo modprobe uhid`
3. Make sure that you can write to `/dev/uhid`. The udev rule from `install.sh` gives this access.

## Run the tests

- Memory backend: `e2e/run.sh`
- TPM of this computer: `E2E_BACKEND=tpm e2e/run.sh`
- One test: `e2e/run.sh -k keepalive`

`run.sh` passes all other arguments to pytest.

## Run the tests with a software TPM

Use swtpm when you do not want to use the TPM of the computer. No root access is necessary.

1. Start two swtpm instances:
   ```bash
   A=$(e2e/tools/start-swtpm-socket.sh /tmp/tpm-a)
   B=$(e2e/tools/start-swtpm-socket.sh /tmp/tpm-b)
   ```
2. Run the tests:
   ```bash
   E2E_BACKEND=tpm E2E_TPM_DEVICE=$A E2E_TPM_DEVICE_ALT=$B e2e/run.sh
   ```
3. Stop the swtpm instances:
   ```bash
   swtpm_ioctl -s --unix /tmp/tpm-a/ctrl.sock
   swtpm_ioctl -s --unix /tmp/tpm-b/ctrl.sock
   ```

NOTE: The AppArmor profile for swtpm can block signals. Thus `kill` does not always stop swtpm.

Without `E2E_TPM_DEVICE_ALT`, the test `test_key_handle_bound_to_tpm` does not run.

## Run an instance for other tools

`e2e/tools/serve.sh` starts one isolated instance and prints its hidraw path. Press Ctrl-C to stop it.

CAUTION: Give the printed hidraw path to each external test tool. Some tools send a reset command. If such a tool selects a real security key, the key loses all its credentials.

## Expected failures

Seven tests have the `xfail` mark because they show known bugs in `linux-id`:

- `test_ping_echo`: the token does not echo CTAPHID_PING.
- `test_unknown_authenticate_ctrl_gets_reply`: the token sends no reply to an unknown U2F control byte.
- `test_wrong_sequence_number_rejected`: the token accepts continuation frames with wrong sequence numbers.
- `test_unallocated_channel_rejected`: the token answers requests on channel IDs that it did not allocate.
- `test_cancel_stops_pending_request`: the token does not obey CTAPHID_CANCEL.
- `test_two_passkeys_same_site_both_discoverable`: a login without a credential list always uses the oldest passkey of the site.
- `test_new_passkey_for_same_user_replaces_old_one`: a second passkey for the same user does not replace the first.

When a bug is fixed, its test passes and the run fails (`xfail_strict`). Then remove the mark.

## What the tests do not cover

- The `--auth fprintd` mode. The unit tests in `fprintd/` cover it.
- A real browser. Use https://demo.yubico.com/webauthn-technical/registration for a manual check.
