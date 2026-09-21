/*
 * Copyright (c) 2026 Owen Deng
 * SPDX-License-Identifier: Apache-2.0
 */

`default_nettype none

`ifndef OTP_PAYLOAD_BYTES
`define OTP_PAYLOAD_BYTES 160
`endif

module tt_um_qd39l_xor_stream (
    input  wire [7:0] ui_in,
    output wire [7:0] uo_out,
    input  wire [7:0] uio_in,
    output wire [7:0] uio_out,
    output wire [7:0] uio_oe,
    input  wire       ena,
    input  wire       clk,
    input  wire       rst_n
);

  wire key_ready;
  wire busy;
  wire out_valid;
  wire done;

  otp_decrypt #(.PAYLOAD_BYTES(`OTP_PAYLOAD_BYTES)) u_decrypt (
      .clk       (clk),
      .rst_n     (rst_n),
      .start     (uio_in[1]),
      .abort     (uio_in[3]),
      .key_data  (ui_in),
      .key_valid (uio_in[0]),
      .out_ready (uio_in[2]),
      .out_data  (uo_out),
      .key_ready (key_ready),
      .busy      (busy),
      .out_valid (out_valid),
      .done      (done)
  );

  // Passive TopMetal1 artwork. The matching GDS/LEF macro is centered in the
  // tile and creates an empty center for functional placement.
  (* keep *)
  topmetal_art art_overlay ();

  assign uio_out = {done, out_valid, busy, key_ready, 4'b0000};
  assign uio_oe  = 8'b1111_0000;

  wire _unused = &{ena, uio_in[7:4], 1'b0};

endmodule
