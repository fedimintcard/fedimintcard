// Metro 0.81 calls the image reader synchronously with either a path or bytes.
const {closeSync, fstatSync, openSync, readSync} = require('node:fs');
const {imageSize} = require('image-size-parser');

const maxHeaderBytes = 512 * 1024;

module.exports = input => {
  if (typeof input !== 'string') {
    return imageSize(input);
  }
  const fd = openSync(input, 'r');
  try {
    const header = Buffer.alloc(Math.min(fstatSync(fd).size, maxHeaderBytes));
    let length = 0;
    while (length < header.length) {
      const count = readSync(fd, header, length, header.length - length, null);
      if (count === 0) break;
      length += count;
    }
    return imageSize(header.subarray(0, length));
  } finally {
    closeSync(fd);
  }
};
