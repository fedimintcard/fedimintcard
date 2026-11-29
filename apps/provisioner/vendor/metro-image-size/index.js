// Metro 0.81 calls the image reader synchronously with either a path or bytes.
const {readFileSync} = require('node:fs');
const {imageSize} = require('image-size-parser');

module.exports = input =>
  imageSize(typeof input === 'string' ? readFileSync(input) : input);
