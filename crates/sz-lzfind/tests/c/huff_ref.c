/* Test-only driver: runs the original 7-Zip Huffman_Generate on records from stdin.
   Record: u32 numSymbols, u32 maxLen, u32 freqs[numSymbols]  ->  u32 p[num], u8 lens[num]. */
#include <stdio.h>
#include <stdlib.h>
#include "HuffEnc.h"
int main(void) {
  unsigned hdr[2];
  static UInt32 freqs[1024], p[1024];
  static Byte lens[1024];
  while (fread(hdr, 4, 2, stdin) == 2) {
    if (fread(freqs, 4, hdr[0], stdin) != hdr[0]) return 1;
    Huffman_Generate(freqs, p, lens, hdr[0], hdr[1]);
    fwrite(p, 4, hdr[0], stdout);
    fwrite(lens, 1, hdr[0], stdout);
  }
  return 0;
}
