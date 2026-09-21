# SPDX-License-Identifier: Apache-2.0

import os
import random
import re
from pathlib import Path

import cocotb
from cocotb.clock import Clock
from cocotb.triggers import ClockCycles, FallingEdge, RisingEdge, Timer

ROOT = Path(__file__).resolve().parents[1]

RST_N = 1
UI_IN = 2
UIO_IN = 3
EXPECTED_UO = 4
EXPECTED_UIO = 5

KEY_VALID = 1 << 0
START = 1 << 1
OUT_READY = 1 << 2
ABORT = 1 << 3

KEY_READY = 1 << 4
BUSY = 1 << 5
OUT_VALID = 1 << 6
DONE = 1 << 7

PAYLOAD_BYTES = int(os.environ.get("OTP_PAYLOAD_BYTES", "160"))
if PAYLOAD_BYTES not in (64, 96, 128, 160):
    raise ValueError(f"unsupported OTP_PAYLOAD_BYTES={PAYLOAD_BYTES}")


def load_ciphertext_from_rtl(payload_bytes):
    """Read the selected ROM bytes from the single source of truth: the RTL."""

    rtl = (ROOT / "src/generated_sample_rom.v").read_text()
    module_match = re.search(
        rf"module encrypted_rom_{payload_bytes}\b(.*?)endmodule", rtl, re.DOTALL
    )
    if module_match is None:
        raise ValueError(f"encrypted_rom_{payload_bytes} not found")
    entries = re.findall(
        r"8'd(\d+):\s*ciphertext\s*=\s*8'h([0-9a-fA-F]{2})",
        module_match.group(1),
    )
    values = {int(address): int(value, 16) for address, value in entries}
    if set(values) != set(range(payload_bytes)):
        raise ValueError(f"encrypted_rom_{payload_bytes} is incomplete")
    return bytes(values[address] for address in range(payload_bytes))


# Deterministic test input only. This is not a production secret or a public-key
# cryptography key; the hardware simply XORs one supplied byte per ROM byte.
PUBLIC_KEY = bytes((73 * index + 41) & 0xFF for index in range(PAYLOAD_BYTES))
PUBLIC_CIPHERTEXT = load_ciphertext_from_rtl(PAYLOAD_BYTES)
EXPECTED_PLAINTEXT = bytes(
    ciphertext ^ key for ciphertext, key in zip(PUBLIC_CIPHERTEXT, PUBLIC_KEY)
)

CLOCK_NS = 100
POST_EDGE_SETTLE_NS = 8


def build_protocol_vectors(ciphertext, key, reset_cycles=3):
    vectors = [
        (f"reset-{cycle}", 0, 0, 0, 0, 0) for cycle in range(reset_cycles)
    ]
    vectors.append(("release-reset", 1, 0, 0, 0, 0))
    vectors.append(("start", 1, 0, START, 0, BUSY | KEY_READY))
    for index, (ciphertext_byte, key_byte) in enumerate(zip(ciphertext, key)):
        vectors.append(
            (
                f"key-{index}",
                1,
                key_byte,
                KEY_VALID,
                ciphertext_byte ^ key_byte,
                BUSY | OUT_VALID,
            )
        )
        vectors.append(
            (
                f"output-{index}",
                1,
                0,
                OUT_READY,
                0,
                DONE if index == len(key) - 1 else BUSY | KEY_READY,
            )
        )
    return vectors


def pack_drive_word(vector):
    return (vector[UI_IN] & 0xFF) | ((vector[UIO_IN] & 0x0F) << 8)


def unpack_drive_word(word):
    return word & 0xFF, (word >> 8) & 0x0F


def pack_capture_word(uo_out, uio_out):
    return ((uio_out >> 4) & 0x0F) | ((uo_out & 0xFF) << 4)


def assert_capture(vector, uo_out, uio_out):
    actual = pack_capture_word(uo_out, uio_out)
    expected = pack_capture_word(vector[EXPECTED_UO], vector[EXPECTED_UIO])
    assert actual == expected, (
        f"expected capture 0x{expected:03x}, got 0x{actual:03x}"
    )


class ReferenceModel:
    """Independent cycle-level model of the externally visible protocol."""

    IDLE = 0
    ACTIVE = 1
    DONE = 2

    def __init__(self, ciphertext):
        self.ciphertext = ciphertext
        self.reset()

    def reset(self):
        self.state = self.IDLE
        self.address = 0
        self.output_register = 0
        self.output_valid = False
        self.input_complete = False

    def key_ready(self, out_ready):
        return (
            self.state == self.ACTIVE
            and not self.input_complete
            and (not self.output_valid or out_ready)
        )

    def step(self, ui_in, uio_in, rst_n=True):
        start = bool(uio_in & START)
        abort = bool(uio_in & ABORT)
        key_valid = bool(uio_in & KEY_VALID)
        out_ready = bool(uio_in & OUT_READY)

        old_state = self.state
        old_output_valid = self.output_valid
        old_output = self.output_register
        old_input_complete = self.input_complete
        accepting_key = key_valid and self.key_ready(out_ready)
        accepting_output = old_output_valid and out_ready

        events = {
            "key_transfer": False,
            "output_transfer": False,
            "output_data": None,
            "simultaneous_transfer": False,
            "ignored_start": old_state == self.ACTIVE and start,
            "abort": abort and rst_n,
            "reset": not rst_n,
        }

        if not rst_n:
            self.reset()
            return events

        if abort:
            self.reset()
            return events

        if old_state == self.IDLE:
            if start:
                self.state = self.ACTIVE
                self.address = 0
                self.output_register = 0
                self.output_valid = False
                self.input_complete = False

        elif old_state == self.ACTIVE:
            if accepting_output:
                self.output_valid = False
                events["output_transfer"] = True
                events["output_data"] = old_output

            if old_input_complete and accepting_output:
                self.state = self.DONE
                self.output_register = 0
                self.output_valid = False
            elif accepting_key:
                self.output_register = self.ciphertext[self.address] ^ ui_in
                self.output_valid = True
                events["key_transfer"] = True
                if self.address == len(self.ciphertext) - 1:
                    self.input_complete = True
                else:
                    self.address += 1

            events["simultaneous_transfer"] = (
                events["key_transfer"] and events["output_transfer"]
            )

        elif old_state == self.DONE and start:
            self.state = self.ACTIVE
            self.address = 0
            self.output_register = 0
            self.output_valid = False
            self.input_complete = False

        return events

    def expected_ports(self, out_ready):
        busy = self.state == self.ACTIVE
        done = self.state == self.DONE
        status_value = (
            (DONE if done else 0)
            | (OUT_VALID if self.output_valid else 0)
            | (BUSY if busy else 0)
            | (KEY_READY if self.key_ready(out_ready) else 0)
        )
        data_value = self.output_register if self.output_valid else 0
        return data_value, status_value


def status(dut, mask):
    return bool(int(dut.uio_out.value) & mask)


def all_status(dut, mask):
    return int(dut.uio_out.value) & mask == mask


def assert_interface_invariants(dut):
    status_value = int(dut.uio_out.value)
    out_valid = bool(status_value & OUT_VALID)
    busy = bool(status_value & BUSY)
    key_ready = bool(status_value & KEY_READY)
    done = bool(status_value & DONE)

    assert int(dut.uio_oe.value) == 0xF0
    assert status_value & 0x0F == 0
    assert not (busy and done)
    assert not (out_valid and done)
    assert not (key_ready and done)
    assert not out_valid or busy
    assert not key_ready or busy
    if not out_valid:
        assert int(dut.uo_out.value) == 0


def assert_matches_model(dut, model, driven_uio, context=""):
    expected_data, expected_status = model.expected_ports(bool(driven_uio & OUT_READY))
    actual_data = int(dut.uo_out.value)
    actual_status = int(dut.uio_out.value)
    suffix = f" ({context})" if context else ""
    assert actual_data == expected_data, (
        f"OUT_DATA expected 0x{expected_data:02x}, got 0x{actual_data:02x}{suffix}"
    )
    assert actual_status == expected_status, (
        f"status expected 0x{expected_status:02x}, got 0x{actual_status:02x}{suffix}"
    )
    assert_interface_invariants(dut)


async def clocked_drive(
    dut,
    ui_in=0,
    uio_in=0,
    *,
    rst_n=1,
    ena=1,
    drive_delay_ns=0,
    settle_ns=POST_EDGE_SETTLE_NS,
):
    """Drive during the low phase, then return after the next sampled edge."""

    await FallingEdge(dut.clk)
    if drive_delay_ns:
        await Timer(drive_delay_ns, unit="ns")
    dut.ena.value = ena
    dut.ui_in.value = ui_in
    dut.uio_in.value = uio_in
    dut.rst_n.value = rst_n
    await RisingEdge(dut.clk)
    await Timer(settle_ns, unit="ns")


async def model_cycle(
    dut,
    model,
    ui_in=0,
    uio_in=0,
    *,
    rst_n=1,
    ena=1,
    drive_delay_ns=0,
    context="",
):
    await clocked_drive(
        dut,
        ui_in,
        uio_in,
        rst_n=rst_n,
        ena=ena,
        drive_delay_ns=drive_delay_ns,
    )
    events = model.step(ui_in, uio_in, bool(rst_n))
    assert_matches_model(dut, model, uio_in, context)
    return events


async def reset_dut(dut):
    dut.ena.value = 1
    dut.ui_in.value = 0
    dut.uio_in.value = 0
    dut.rst_n.value = 0
    await ClockCycles(dut.clk, 3)
    dut.rst_n.value = 1
    await RisingEdge(dut.clk)
    await Timer(2, unit="ns")

    assert int(dut.uio_oe.value) == 0xF0
    assert not status(dut, KEY_READY)
    assert not status(dut, BUSY)
    assert not status(dut, OUT_VALID)
    assert not status(dut, DONE)
    assert int(dut.uo_out.value) == 0
    assert_interface_invariants(dut)


async def pulse_start(dut):
    dut.uio_in.value = START
    await RisingEdge(dut.clk)
    await Timer(2, unit="ns")
    dut.uio_in.value = 0
    assert status(dut, BUSY)
    assert status(dut, KEY_READY)
    assert not status(dut, DONE)


async def run_transaction(dut, key, random_stalls=False):
    rng = random.Random(0x51C0)
    sent = 0
    received = bytearray()
    held_output = None

    for _ in range(2000):
        await FallingEdge(dut.clk)

        valid = status(dut, OUT_VALID)
        data = int(dut.uo_out.value)
        if held_output is not None:
            assert valid and data == held_output, "stalled output changed"

        accept_output = not random_stalls or not valid or rng.randrange(4) != 0
        ready_bits = OUT_READY if accept_output else 0

        # key_ready is combinationally affected by out_ready.  Drive the
        # receiver decision first and allow it to settle before deciding
        # whether a key byte transfers on this edge.
        dut.uio_in.value = ready_bits
        await Timer(1, unit="ns")
        can_send = status(dut, KEY_READY)
        send_key = can_send and sent < len(key)
        if random_stalls and send_key and rng.randrange(5) == 0:
            send_key = False

        if send_key:
            dut.ui_in.value = key[sent]
            dut.uio_in.value = ready_bits | KEY_VALID
        else:
            dut.ui_in.value = rng.randrange(256)
            dut.uio_in.value = ready_bits

        transferred_output = valid and accept_output
        transferred_value = data
        transferred_key = send_key

        await RisingEdge(dut.clk)
        await Timer(2, unit="ns")

        if transferred_output:
            received.append(transferred_value)
            held_output = None
        elif valid:
            held_output = data
        if transferred_key:
            sent += 1

        if status(dut, DONE):
            dut.uio_in.value = 0
            assert sent == PAYLOAD_BYTES
            return bytes(received)

    raise AssertionError("transaction timed out")


async def start_clock_and_reset(dut):
    cocotb.start_soon(Clock(dut.clk, CLOCK_NS, unit="ns").start())
    await reset_dut(dut)


@cocotb.test()
async def test_shared_clock_step_and_pio_replay_vectors(dut):
    """Replay the exact vector/packing contract used by both board drivers."""

    cocotb.start_soon(Clock(dut.clk, CLOCK_NS, unit="ns").start())
    vectors = build_protocol_vectors(PUBLIC_CIPHERTEXT, PUBLIC_KEY)
    observed = bytearray()

    for vector in vectors:
        # The PIO adapter receives the same logical values, packed across the
        # contiguous GPIO17..28 drive window.
        ui_in, uio_in = unpack_drive_word(pack_drive_word(vector))
        await clocked_drive(
            dut,
            ui_in,
            uio_in,
            rst_n=vector[RST_N],
        )
        uo_out = int(dut.uo_out.value)
        uio_out = int(dut.uio_out.value)
        assert_capture(vector, uo_out, uio_out)
        assert pack_capture_word(uo_out, uio_out) == pack_capture_word(
            vector[EXPECTED_UO], vector[EXPECTED_UIO]
        )
        if uio_out & OUT_VALID:
            observed.append(uo_out)

    assert bytes(observed) == EXPECTED_PLAINTEXT
    assert status(dut, DONE)


@cocotb.test()
async def test_correct_decryption_with_stalls(dut):
    cocotb.start_soon(Clock(dut.clk, 100, unit="ns").start())
    assert bytes(a ^ b for a, b in zip(PUBLIC_CIPHERTEXT, PUBLIC_KEY)) == EXPECTED_PLAINTEXT
    await reset_dut(dut)
    await pulse_start(dut)
    plaintext = await run_transaction(dut, PUBLIC_KEY, random_stalls=True)

    assert plaintext == EXPECTED_PLAINTEXT
    assert len(plaintext) == PAYLOAD_BYTES
    assert status(dut, DONE)
    assert not status(dut, BUSY)
    assert not status(dut, KEY_READY)
    assert not status(dut, OUT_VALID)
    assert int(dut.uo_out.value) == 0


@cocotb.test()
async def test_key_timing_back_to_back_and_repeat(dut):
    cocotb.start_soon(Clock(dut.clk, 100, unit="ns").start())
    await reset_dut(dut)

    # Data on ui_in is ignored before START and while KEY_VALID is low.
    dut.ui_in.value = PUBLIC_KEY[0]
    dut.uio_in.value = KEY_VALID | OUT_READY
    await ClockCycles(dut.clk, 3)
    assert not status(dut, OUT_VALID)
    assert not status(dut, BUSY)

    await pulse_start(dut)
    dut.ui_in.value = 0xFF
    dut.uio_in.value = OUT_READY
    await ClockCycles(dut.clk, 4)
    assert status(dut, KEY_READY)
    assert not status(dut, OUT_VALID)

    first = await run_transaction(dut, PUBLIC_KEY)
    assert first == EXPECTED_PLAINTEXT

    # START is accepted directly from DONE for a repeated session.
    await pulse_start(dut)
    second = await run_transaction(dut, PUBLIC_KEY)
    assert second == EXPECTED_PLAINTEXT


@cocotb.test()
async def test_abort_and_reset_clear_progress(dut):
    cocotb.start_soon(Clock(dut.clk, 100, unit="ns").start())
    await reset_dut(dut)
    await pulse_start(dut)

    # Queue one byte without accepting it, then abort.
    dut.ui_in.value = PUBLIC_KEY[0]
    dut.uio_in.value = KEY_VALID
    await RisingEdge(dut.clk)
    await Timer(2, unit="ns")
    assert status(dut, OUT_VALID)
    dut.uio_in.value = ABORT
    await RisingEdge(dut.clk)
    await Timer(2, unit="ns")
    dut.uio_in.value = 0
    assert not status(dut, BUSY)
    assert not status(dut, OUT_VALID)
    assert not status(dut, DONE)
    assert int(dut.uo_out.value) == 0

    await pulse_start(dut)
    dut.ui_in.value = PUBLIC_KEY[0]
    dut.uio_in.value = KEY_VALID
    await RisingEdge(dut.clk)
    await Timer(2, unit="ns")
    dut.rst_n.value = 0
    await RisingEdge(dut.clk)
    await Timer(2, unit="ns")
    dut.rst_n.value = 1
    dut.uio_in.value = 0
    await RisingEdge(dut.clk)
    await Timer(2, unit="ns")
    assert not status(dut, BUSY)
    assert not status(dut, OUT_VALID)
    assert not status(dut, DONE)
    assert int(dut.uo_out.value) == 0


@cocotb.test()
async def test_wrong_key_is_not_authenticated(dut):
    cocotb.start_soon(Clock(dut.clk, 100, unit="ns").start())
    await reset_dut(dut)
    await pulse_start(dut)

    wrong_key = bytearray(PUBLIC_KEY)
    wrong_key[37] ^= 0x80
    plaintext = await run_transaction(dut, wrong_key)

    assert len(plaintext) == PAYLOAD_BYTES
    assert plaintext != EXPECTED_PLAINTEXT
    assert plaintext[37] == (EXPECTED_PLAINTEXT[37] ^ 0x80)
    assert plaintext[:37] == EXPECTED_PLAINTEXT[:37]
    assert plaintext[38:] == EXPECTED_PLAINTEXT[38:]


@cocotb.test()
async def test_zero_and_all_ones_key_known_answers(dut):
    """Exercise both key values for every fixed ROM bit without a secret key."""

    await start_clock_and_reset(dut)

    await pulse_start(dut)
    zero_result = await run_transaction(dut, bytes(PAYLOAD_BYTES), random_stalls=True)
    assert zero_result == PUBLIC_CIPHERTEXT

    await pulse_start(dut)
    ones_result = await run_transaction(dut, bytes([0xFF]) * PAYLOAD_BYTES, random_stalls=True)
    assert ones_result == bytes(value ^ 0xFF for value in PUBLIC_CIPHERTEXT)


@cocotb.test()
async def test_final_byte_backpressure_and_done_timing(dut):
    """DONE must wait for acceptance of the final, indefinitely stable byte."""

    await start_clock_and_reset(dut)
    await pulse_start(dut)

    for index, key_byte in enumerate(PUBLIC_KEY):
        assert status(dut, KEY_READY)
        await clocked_drive(dut, key_byte, KEY_VALID)
        expected = PUBLIC_CIPHERTEXT[index] ^ key_byte
        assert status(dut, OUT_VALID)
        assert int(dut.uo_out.value) == expected
        assert status(dut, BUSY)
        assert not status(dut, DONE)

        if index == PAYLOAD_BYTES - 1:
            assert not status(dut, KEY_READY)
            for hold_cycle in range(96):
                noise = (hold_cycle * 73 + 19) & 0xFF
                await clocked_drive(dut, noise, KEY_VALID | START)
                assert status(dut, OUT_VALID)
                assert status(dut, BUSY)
                assert not status(dut, KEY_READY)
                assert not status(dut, DONE)
                assert int(dut.uo_out.value) == expected

            # KEY_VALID and START are both ignored here; only accepting the
            # pending final output may complete the session.
            await clocked_drive(dut, 0xA5, OUT_READY | KEY_VALID | START)
            assert status(dut, DONE)
            assert not status(dut, BUSY)
            assert not status(dut, OUT_VALID)
            assert not status(dut, KEY_READY)
            assert int(dut.uo_out.value) == 0
        else:
            await clocked_drive(dut, 0, OUT_READY)
            assert status(dut, BUSY)
            assert status(dut, KEY_READY)
            assert not status(dut, OUT_VALID)


@cocotb.test()
async def test_one_byte_per_clock_simultaneous_handshakes(dut):
    """Consume byte N while accepting key N+1 on the same rising edge."""

    await start_clock_and_reset(dut)
    await pulse_start(dut)

    await clocked_drive(dut, PUBLIC_KEY[0], KEY_VALID)
    assert status(dut, OUT_VALID)
    assert int(dut.uo_out.value) == EXPECTED_PLAINTEXT[0]

    observed = bytearray()
    for index in range(1, PAYLOAD_BYTES):
        observed.append(int(dut.uo_out.value))
        assert status(dut, OUT_VALID)
        if index == 1:
            assert not status(dut, KEY_READY)
        else:
            # OUT_READY remains asserted between pipelined cycles.
            assert status(dut, KEY_READY)

        # OUT_READY makes KEY_READY rise combinationally before the edge. The
        # edge then consumes the old output and accepts the next key together.
        await FallingEdge(dut.clk)
        dut.ui_in.value = PUBLIC_KEY[index]
        dut.uio_in.value = KEY_VALID | OUT_READY
        await Timer(10, unit="ns")
        assert all_status(dut, KEY_READY | OUT_VALID)
        await RisingEdge(dut.clk)
        await Timer(POST_EDGE_SETTLE_NS, unit="ns")
        assert status(dut, OUT_VALID)
        assert int(dut.uo_out.value) == EXPECTED_PLAINTEXT[index]

    observed.append(int(dut.uo_out.value))
    await clocked_drive(dut, 0, OUT_READY)
    assert bytes(observed) == EXPECTED_PLAINTEXT
    assert status(dut, DONE)
    assert not status(dut, BUSY | KEY_READY | OUT_VALID)


@cocotb.test()
async def test_control_priority_collisions(dut):
    """Check reset/abort priority and START behavior in every controller state."""

    await start_clock_and_reset(dut)

    # ABORT wins over every other request in IDLE.
    await clocked_drive(dut, 0xFF, START | ABORT | KEY_VALID | OUT_READY)
    assert not status(dut, BUSY | KEY_READY | OUT_VALID | DONE)

    await clocked_drive(dut, 0, START)
    assert all_status(dut, BUSY | KEY_READY)

    # START is ignored in ACTIVE, so the key is accepted at address zero.
    await clocked_drive(dut, PUBLIC_KEY[0], START | KEY_VALID)
    assert all_status(dut, BUSY | OUT_VALID)
    assert int(dut.uo_out.value) == EXPECTED_PLAINTEXT[0]

    # ABORT wins over START, key acceptance, and output acceptance together.
    await clocked_drive(
        dut,
        PUBLIC_KEY[1],
        START | ABORT | KEY_VALID | OUT_READY,
    )
    assert not status(dut, BUSY | KEY_READY | OUT_VALID | DONE)
    assert int(dut.uo_out.value) == 0

    # Synchronous reset also clears a maximally conflicting cycle.
    await clocked_drive(
        dut,
        0xA5,
        START | ABORT | KEY_VALID | OUT_READY,
        rst_n=0,
        ena=0,
    )
    assert not status(dut, BUSY | KEY_READY | OUT_VALID | DONE)
    await clocked_drive(dut, 0, 0, rst_n=1)

    await pulse_start(dut)
    assert await run_transaction(dut, PUBLIC_KEY) == EXPECTED_PLAINTEXT
    assert status(dut, DONE)

    # In DONE, ABORT wins over the request to start a new session.
    await clocked_drive(dut, 0x5A, START | ABORT | KEY_VALID | OUT_READY)
    assert not status(dut, BUSY | KEY_READY | OUT_VALID | DONE)


@cocotb.test()
async def test_subcycle_control_glitches_are_not_transactions(dut):
    """Pulses that do not cross a rising edge must not change sequential state."""

    await start_clock_and_reset(dut)

    async def low_phase_glitch(ui_value, uio_value, *, glitch_reset=False):
        await FallingEdge(dut.clk)
        await Timer(10, unit="ns")
        dut.ui_in.value = ui_value
        dut.uio_in.value = uio_value
        if glitch_reset:
            dut.rst_n.value = 0
        await Timer(12, unit="ns")
        dut.ui_in.value = 0
        dut.uio_in.value = 0
        dut.rst_n.value = 1
        await RisingEdge(dut.clk)
        await Timer(POST_EDGE_SETTLE_NS, unit="ns")

    await low_phase_glitch(0xA5, START | KEY_VALID | OUT_READY)
    assert not status(dut, BUSY | KEY_READY | OUT_VALID | DONE)

    await pulse_start(dut)
    await low_phase_glitch(PUBLIC_KEY[0], KEY_VALID)
    assert all_status(dut, BUSY | KEY_READY)
    assert not status(dut, OUT_VALID)

    await clocked_drive(dut, PUBLIC_KEY[0], KEY_VALID)
    held_value = int(dut.uo_out.value)
    assert status(dut, OUT_VALID)

    await low_phase_glitch(0xFF, ABORT | OUT_READY | START, glitch_reset=True)
    assert all_status(dut, BUSY | OUT_VALID)
    assert not status(dut, DONE)
    assert int(dut.uo_out.value) == held_value


@cocotb.test()
async def test_done_persistence_under_input_noise(dut):
    """DONE is sticky and all non-START traffic is ignored after completion."""

    await start_clock_and_reset(dut)
    await pulse_start(dut)
    assert await run_transaction(dut, PUBLIC_KEY, random_stalls=True) == EXPECTED_PLAINTEXT

    rng = random.Random(0xD04E)
    for cycle in range(80):
        controls = rng.randrange(16) & ~(START | ABORT)
        controls |= rng.randrange(16) << 4
        await clocked_drive(
            dut,
            rng.randrange(256),
            controls,
            ena=rng.randrange(2),
            drive_delay_ns=rng.randrange(0, 31),
        )
        assert status(dut, DONE)
        assert not status(dut, BUSY | KEY_READY | OUT_VALID)
        assert int(dut.uo_out.value) == 0

    # START establishes a clean new session; coincident KEY_VALID is not
    # consumed on this transition out of DONE.
    await clocked_drive(dut, 0xCC, START | KEY_VALID | OUT_READY)
    assert all_status(dut, BUSY | KEY_READY)
    assert not status(dut, OUT_VALID | DONE)


@cocotb.test()
async def test_randomized_cycle_accurate_reference_model(dut):
    """Compare every edge of randomized traffic against an independent model."""

    await start_clock_and_reset(dut)
    model = ReferenceModel(PUBLIC_CIPHERTEXT)
    assert_matches_model(dut, model, 0, "initial reset")

    coverage = {
        "key_transfer": 0,
        "output_transfer": 0,
        "simultaneous_transfer": 0,
        "ignored_start": 0,
        "backpressure": 0,
        "valid_while_not_ready": 0,
        "active_abort": 0,
        "active_reset": 0,
    }

    for seed in (0x51C0, 0xA55A, 0xC0FFEE):
        rng = random.Random(seed)

        # Return to a known state without bypassing the model.
        await model_cycle(dut, model, uio_in=ABORT, context=f"seed={seed}: abort")
        await model_cycle(
            dut,
            model,
            uio_in=START,
            drive_delay_ns=rng.randrange(0, 31),
            context=f"seed={seed}: start",
        )

        key = bytes(rng.randrange(256) for _ in range(PAYLOAD_BYTES))
        expected = bytes(a ^ b for a, b in zip(PUBLIC_CIPHERTEXT, key))
        sent = 0
        received = bytearray()

        for cycle in range(PAYLOAD_BYTES * 12 + 200):
            out_ready = rng.random() < 0.63
            send_valid = sent < PAYLOAD_BYTES and rng.random() < 0.71
            controls = (OUT_READY if out_ready else 0) | (KEY_VALID if send_valid else 0)
            if rng.random() < 0.12:
                controls |= START  # Deliberate ignored restart attempts.
            controls |= rng.randrange(16) << 4  # Wrapper must ignore unused inputs.

            ui_value = key[sent] if send_valid else rng.randrange(256)
            if model.output_valid and not out_ready:
                coverage["backpressure"] += 1
            if send_valid and not model.key_ready(out_ready):
                coverage["valid_while_not_ready"] += 1

            events = await model_cycle(
                dut,
                model,
                ui_value,
                controls,
                ena=rng.randrange(2),
                drive_delay_ns=rng.randrange(0, 31),
                context=f"seed={seed}, cycle={cycle}",
            )
            for name in (
                "key_transfer",
                "output_transfer",
                "simultaneous_transfer",
                "ignored_start",
            ):
                coverage[name] += int(events[name])
            if events["key_transfer"]:
                sent += 1
            if events["output_transfer"]:
                received.append(events["output_data"])

            if model.state == model.DONE:
                break
        else:
            raise AssertionError(f"randomized session timed out for seed {seed}")

        assert sent == PAYLOAD_BYTES
        assert bytes(received) == expected

    # Chaos traffic explores reset/abort/start/key/output collisions in every
    # state, still checked on every edge against the same reference model.
    rng = random.Random(0xBAD5EED)
    for cycle in range(1400):
        old_state = model.state
        rst_n = rng.random() >= 0.018
        controls = rng.randrange(16) | (rng.randrange(16) << 4)
        if old_state == model.ACTIVE and controls & ABORT and rst_n:
            coverage["active_abort"] += 1
        if old_state == model.ACTIVE and not rst_n:
            coverage["active_reset"] += 1
        if model.output_valid and not (controls & OUT_READY):
            coverage["backpressure"] += 1

        await model_cycle(
            dut,
            model,
            rng.randrange(256),
            controls,
            rst_n=int(rst_n),
            ena=rng.randrange(2),
            drive_delay_ns=rng.randrange(0, 31),
            context=f"chaos cycle={cycle}",
        )

    assert coverage["key_transfer"] >= PAYLOAD_BYTES * 3
    assert coverage["output_transfer"] >= PAYLOAD_BYTES * 3
    assert coverage["simultaneous_transfer"] >= PAYLOAD_BYTES
    assert coverage["ignored_start"] >= 20
    assert coverage["backpressure"] >= 20
    assert coverage["valid_while_not_ready"] >= 20
    assert coverage["active_abort"] >= 3
    assert coverage["active_reset"] >= 1
