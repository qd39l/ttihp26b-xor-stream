/*
 * Copyright (c) 2026 Owen Deng
 * SPDX-License-Identifier: Apache-2.0
 *
 * Selects one generated, constant ciphertext ROM.  Generate branches ensure
 * synthesis retains only the requested size.
 */

`default_nettype none

module encrypted_rom #(
    parameter integer ROM_BYTES = 128
) (
    input  wire [7:0] address,
    output wire [7:0] ciphertext
);
  generate
    if (ROM_BYTES == 64) begin : gen_rom_64
      encrypted_rom_64 u_rom (.address(address), .ciphertext(ciphertext));
    end else if (ROM_BYTES == 96) begin : gen_rom_96
      encrypted_rom_96 u_rom (.address(address), .ciphertext(ciphertext));
    end else if (ROM_BYTES == 128) begin : gen_rom_128
      encrypted_rom_128 u_rom (.address(address), .ciphertext(ciphertext));
    end else if (ROM_BYTES == 160) begin : gen_rom_160
      encrypted_rom_160 u_rom (.address(address), .ciphertext(ciphertext));
    end else begin : gen_invalid_size
      assign ciphertext = 8'h00;
    end
  endgenerate
endmodule
