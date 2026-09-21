/*
 * Copyright (c) 2026 Owen Deng
 * SPDX-License-Identifier: Apache-2.0
 */

`default_nettype none

module otp_decrypt #(
    parameter integer PAYLOAD_BYTES = 128
) (
    input  wire       clk,
    input  wire       rst_n,
    input  wire       start,
    input  wire       abort,
    input  wire [7:0] key_data,
    input  wire       key_valid,
    output wire       key_ready,
    output wire [7:0] out_data,
    output wire       out_valid,
    input  wire       out_ready,
    output wire       busy,
    output wire       done
);
  localparam [1:0] STATE_IDLE   = 2'd0;
  localparam [1:0] STATE_ACTIVE = 2'd1;
  localparam [1:0] STATE_DONE   = 2'd2;
  localparam integer LAST_ADDRESS = PAYLOAD_BYTES - 1;

  reg [1:0] state;
  reg [7:0] address;
  reg [7:0] output_register;
  reg       output_valid_register;
  reg       input_complete;

  wire [7:0] ciphertext;
  encrypted_rom #(.ROM_BYTES(PAYLOAD_BYTES)) u_rom (
      .address    (address),
      .ciphertext (ciphertext)
  );

  assign key_ready = (state == STATE_ACTIVE) && !input_complete &&
                     (!output_valid_register || out_ready);
  assign out_data  = output_valid_register ? output_register : 8'h00;
  assign out_valid = output_valid_register;
  assign busy      = (state == STATE_ACTIVE);
  assign done      = (state == STATE_DONE);

  always @(posedge clk) begin
    if (!rst_n) begin
      state                 <= STATE_IDLE;
      address               <= 8'h00;
      output_register       <= 8'h00;
      output_valid_register <= 1'b0;
      input_complete        <= 1'b0;
    end else if (abort) begin
      state                 <= STATE_IDLE;
      address               <= 8'h00;
      output_register       <= 8'h00;
      output_valid_register <= 1'b0;
      input_complete        <= 1'b0;
    end else begin
      case (state)
        STATE_IDLE: begin
          if (start) begin
            state                 <= STATE_ACTIVE;
            address               <= 8'h00;
            output_register       <= 8'h00;
            output_valid_register <= 1'b0;
            input_complete        <= 1'b0;
          end
        end

        STATE_ACTIVE: begin
          if (output_valid_register && out_ready)
            output_valid_register <= 1'b0;

          if (input_complete && output_valid_register && out_ready) begin
            state                 <= STATE_DONE;
            output_register       <= 8'h00;
            output_valid_register <= 1'b0;
          end else if (key_valid && key_ready) begin
            output_register       <= ciphertext ^ key_data;
            output_valid_register <= 1'b1;
            if ({24'b0, address} == LAST_ADDRESS)
              input_complete <= 1'b1;
            else
              address <= address + 1'b1;
          end
        end

        STATE_DONE: begin
          if (start) begin
            state                 <= STATE_ACTIVE;
            address               <= 8'h00;
            output_register       <= 8'h00;
            output_valid_register <= 1'b0;
            input_complete        <= 1'b0;
          end
        end

        default: begin
          state                 <= STATE_IDLE;
          address               <= 8'h00;
          output_register       <= 8'h00;
          output_valid_register <= 1'b0;
          input_complete        <= 1'b0;
        end
      endcase
    end
  end

endmodule
