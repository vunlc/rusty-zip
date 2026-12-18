/* Test-only driver: runs the original 7-Zip match finder (LzFind.c / LzFindMt.c) on stdin data
   and prints the match stream. Usage:
   mf_ref mt btMode numHashBytes numHashBytesMin historySize matchMaxLen cutValue zip direct keepBefore readChunk bigHash */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "LzFind.h"
#include "LzFindMt.h"

static void *SzAlloc(ISzAllocPtr p, size_t size) { (void)p; return malloc(size); }
static void SzFree(ISzAllocPtr p, void *a) { (void)p; free(a); }
static const ISzAlloc g_Alloc = { SzAlloc, SzFree };

static unsigned char *g_data; static size_t g_size, g_pos, g_chunk;
static SRes MyRead(ISeqInStreamPtr p, void *buf, size_t *size) {
  size_t n = *size; (void)p;
  if (n > g_size - g_pos) n = g_size - g_pos;
  if (g_chunk && n > g_chunk) n = g_chunk;
  memcpy(buf, g_data + g_pos, n); g_pos += n; *size = n; return SZ_OK;
}
static ISeqInStream g_stream = { MyRead };

static void put(UInt32 v) { fwrite(&v, 4, 1, stdout); }

int main(int argc, char **argv) {
  if (argc < 13) return 2;
  int mt = atoi(argv[1]);
  CMatchFinder mf; CMatchFinderMt mfmt; IMatchFinder2 vt;
  size_t cap = 1 << 20; g_data = malloc(cap);
  for (;;) { size_t n = fread(g_data + g_size, 1, cap - g_size, stdin); g_size += n; if (n == 0) break; if (g_size == cap) { cap *= 2; g_data = realloc(g_data, cap);} }
  MatchFinder_Construct(&mf);
  mf.btMode = (Byte)atoi(argv[2]);
  mf.numHashBytes = (UInt32)atoi(argv[3]);
  mf.numHashBytes_Min = (Byte)atoi(argv[4]);
  UInt32 hist = (UInt32)atoi(argv[5]), mml = (UInt32)atoi(argv[6]);
  mf.cutValue = (UInt32)atoi(argv[7]);
  int zip = atoi(argv[8]), direct = atoi(argv[9]);
  UInt32 keepBefore = (UInt32)atoi(argv[10]);
  g_chunk = (size_t)atol(argv[11]);
  mf.bigHash = (Byte)atoi(argv[12]);
  if (direct) { MatchFinder_SET_DIRECT_INPUT_BUF(&mf, g_data, g_size) }
  else { MatchFinder_SET_STREAM(&mf, &g_stream) }
  void *obj;
  if (mt) {
    mfmt.MatchFinder = &mf;
    MatchFinderMt_Construct(&mfmt);
    if (MatchFinderMt_Create(&mfmt, hist, keepBefore, mml, 274, &g_Alloc) != SZ_OK) return 3;
    MatchFinderMt_CreateVTable(&mfmt, &vt);
    if (MatchFinderMt_InitMt(&mfmt) != SZ_OK) return 4;
    obj = &mfmt;
  } else {
    if (!MatchFinder_Create(&mf, hist, keepBefore, mml, 274, &g_Alloc)) return 3;
    MatchFinder_CreateVTable(&mf, &vt);
    obj = &mf;
  }
  vt.Init(obj);
  UInt32 *d = malloc(4 * 1024);
  UInt32 x = 12345;
  for (;;) {
    UInt32 avail = vt.GetNumAvailableBytes(obj);
    put(avail);
    if (avail == 0) break;
    x = x * 1103515245u + 12345u;
    if (((x >> 16) & 7) == 0) {
      UInt32 n = 1 + ((x >> 8) & 31);
      if (n > avail) n = avail;
      put(0xFFFFFFFF); put(n);
      if (zip) { if (mf.btMode) Bt3Zip_MatchFinder_Skip(&mf, n); else Hc3Zip_MatchFinder_Skip(&mf, n); }
      else vt.Skip(obj, n);
    } else {
      UInt32 num;
      if (zip) num = (UInt32)((mf.btMode ? Bt3Zip_MatchFinder_GetMatches(&mf, d) : Hc3Zip_MatchFinder_GetMatches(&mf, d)) - d);
      else num = (UInt32)(vt.GetMatches(obj, d) - d);
      put(num);
      fwrite(d, 4, num, stdout);
    }
  }
  if (mt) MatchFinderMt_Destruct(&mfmt, &g_Alloc);
  MatchFinder_Free(&mf, &g_Alloc);
  return 0;
}
