export function concatenateBuffers(...buffers: buffer[]): buffer {
  let length = 0;
  for (const buf of buffers) {
    length += buffer.len(buf);
  }

  const result = buffer.create(length);
  let offset = 0;
  for (const buf of buffers) {
    const length = buffer.len(buf);
    buffer.copy(result, offset, buf, 0, length);
    offset += length;
  }

  return result;
}