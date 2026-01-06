//dg_buffer.h - DG_BUFFER API (replaces std::vector<uint8_t>)
#ifndef DG_BUFFER_H
#define DG_BUFFER_H

#include "dg_types.h"

//

//initialize a buffer with given initial capacity
BOOL DgBufInit(DG_BUFFER* buf, uint32_t capacity);

//initialize from existing data (copies data)
BOOL DgBufInitFrom(DG_BUFFER* buf, const uint8_t* data, uint32_t len);

//free buffer memory
void DgBufFree(DG_BUFFER* buf);

//clear buffer (sets length to 0 but keeps capacity)
void DgBufClear(DG_BUFFER* buf);

//ensure buffer has at least 'needed' bytes of capacity
BOOL DgBufReserve(DG_BUFFER* buf, uint32_t needed);

//resize buffer to exact length (grows capacity if needed)
BOOL DgBufResize(DG_BUFFER* buf, uint32_t newLen);

//append a single byte
BOOL DgBufAppendByte(DG_BUFFER* buf, uint8_t b);

//append multiple bytes
BOOL DgBufAppend(DG_BUFFER* buf, const uint8_t* data, uint32_t len);

//append another buffer
BOOL DgBufAppendBuf(DG_BUFFER* buf, const DG_BUFFER* src);

//insert bytes at position (shifts existing data)
BOOL DgBufInsert(DG_BUFFER* buf, uint32_t pos, const uint8_t* data, uint32_t len);

//prepend bytes at beginning
BOOL DgBufPrepend(DG_BUFFER* buf, const uint8_t* data, uint32_t len);

//copy from another buffer
BOOL DgBufCopy(DG_BUFFER* dst, const DG_BUFFER* src);

//assign data (replaces content)
BOOL DgBufAssign(DG_BUFFER* buf, const uint8_t* data, uint32_t len);

//get pointer to data at offset
uint8_t* DgBufAt(DG_BUFFER* buf, uint32_t offset);

//get const pointer to data
const uint8_t* DgBufData(const DG_BUFFER* buf);

//get current length
uint32_t DgBufLen(const DG_BUFFER* buf);

//check if empty
BOOL DgBufEmpty(const DG_BUFFER* buf);


//append uint16 in little-endian
BOOL DgBufAppendU16LE(DG_BUFFER* buf, uint16_t v);

//append uint32 in little-endian
BOOL DgBufAppendU32LE(DG_BUFFER* buf, uint32_t v);

//append uint16 in big-endian
BOOL DgBufAppendU16BE(DG_BUFFER* buf, uint16_t v);

//append uint32 in big-endian
BOOL DgBufAppendU32BE(DG_BUFFER* buf, uint32_t v);

//append zeros
BOOL DgBufAppendZeros(DG_BUFFER* buf, uint32_t count);


//append DER length encoding
BOOL DgBufAppendDerLen(DG_BUFFER* buf, uint32_t len);

//calculate bytes needed for DER length
uint32_t DgDerLenSize(uint32_t len);

//append complete TLV (tag + DER length + value)
BOOL DgBufAppendTLV(DG_BUFFER* buf, uint8_t tag, const uint8_t* value, uint32_t valueLen);

#endif //dG_BUFFER_H
