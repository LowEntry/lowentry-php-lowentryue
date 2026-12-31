Added Deflate and Huffman compression (`compressDeflateV1`, `decompressDeflateV1`, `compressHuffman`, `decompressHuffman`), with the same results as the plugins. Deflate compresses a lot better than LZF. The result is standard Deflate data (RFC 1951).

All decompress functions can now be given a maximum size. Use it when the data comes from someone else, because a small amount of data can become very large.

Fixed a warning when reading a damaged RSA key.
