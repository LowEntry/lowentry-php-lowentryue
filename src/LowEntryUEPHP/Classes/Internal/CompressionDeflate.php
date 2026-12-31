<?php

namespace LowEntryUEPHP\Classes\Internal;

use LowEntryUEPHP\LowEntry;


/**
 * Deflate, the algorithm of zip, gzip and png (RFC 1951), without a header or a checksum.
 *
 * It finds sequences that were in the data before, and replaces them by a length and a distance (LZ77). What remains is written with Huffman codes: bytes and lengths that are used often get a short code, others a longer one.
 *
 * The code of the Unreal Engine plugin and the Java library is the same, they have to give exactly the same bytes.
 */
class CompressionDeflate
{
	const MIN_MATCH = 3;
	const MAX_MATCH = 258;
	const WINDOW_SIZE = 32768;
	
	/** A match of 3 bytes costs more than it saves when it's further away than this */
	const MAX_DISTANCE_OF_MIN_MATCH = 4096;
	
	/** How many earlier places are tried for every match, more is slower and compresses a bit better */
	const MAX_TRIES = 128;
	
	/** Matches that are shorter than this are only used if the next byte doesn't have a longer one */
	const LAZY_MATCH = 32;
	
	/** Every block has its own Huffman codes */
	const MAX_BLOCK_TOKENS = 16384;
	const MAX_STORED_SIZE = 65535;
	
	const END_OF_BLOCK = 256;
	const LITERAL_COUNT = 286;
	const DISTANCE_COUNT = 30;
	const LENGTH_CODE_COUNT = 19;
	const MAX_BITS = 15;
	const MAX_LENGTH_CODE_BITS = 7;
	
	public static $LENGTH_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
	public static $LENGTH_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
	public static $DISTANCE_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
	public static $DISTANCE_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
	public static $LENGTH_CODE_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
	
	
	/**
	 * Without searching for sequences only the Huffman codes remain. The result can be decompressed in the same way.
	 *
	 * @param int[] $data Byte array
	 * @param bool  $findSequences
	 *
	 * @return int[] Byte array
	 */
	public static function compress($data, $findSequences)
	{
		$compressor = new CompressionDeflateCompressor($data);
		return $compressor->compress($findSequences);
	}
	
	/**
	 * Returns null if the data isn't valid, or if it becomes larger than maxSize (0 means that there is no limit).
	 *
	 * @param int[] $data Byte array
	 * @param int $maxSize
	 *
	 * @return int[]|null Byte array
	 */
	public static function decompress($data, $maxSize = 0)
	{
		$decompressor = new CompressionDeflateDecompressor($data, $maxSize);
		return $decompressor->decompress();
	}
	
	
	/**
	 * @return int[]
	 */
	public static function fixedLiteralLengths()
	{
		return \array_merge(\array_fill(0, 144, 8), \array_fill(0, 112, 9), \array_fill(0, 24, 7), \array_fill(0, 8, 8));
	}
	
	/**
	 * Gives every symbol that is used the length of its Huffman code: the more it's used, the shorter it is.
	 *
	 * @param int[] $counts
	 * @param int   $maxBits
	 *
	 * @return int[]
	 */
	public static function codeLengths($counts, $maxBits)
	{
		// sorted by how often they're used, and by symbol if that is the same
		$sorted = [];
		foreach($counts as $symbol => $count)
		{
			if($count > 0)
			{
				$sorted[] = ($count << 9) | $symbol;
			}
		}
		// there are always at least 2 codes, some decompressors don't accept less
		for($symbol = 0; \count($sorted) < 2; $symbol++)
		{
			if($counts[$symbol] == 0)
			{
				$sorted[] = $symbol;
			}
		}
		\sort($sorted);
		$used = \count($sorted);
		
		// builds the tree, by always joining the 2 that are used the least. The first ones are the symbols, after that the joined ones, which are made in the right order already
		$nodes = (2 * $used) - 1;
		$weights = LowEntry::createArray($nodes, 0);
		$parents = LowEntry::createArray($nodes, 0);
		for($i = 0; $i < $used; $i++)
		{
			$weights[$i] = $sorted[$i] >> 9;
		}
		$symbolIndex = 0;
		$joinedIndex = $used;
		for($node = $used; $node < $nodes; $node++)
		{
			for($i = 0; $i < 2; $i++)
			{
				if(($symbolIndex < $used) && (($joinedIndex >= $node) || ($weights[$symbolIndex] <= $weights[$joinedIndex])))
				{
					$smallest = $symbolIndex++;
				}
				else
				{
					$smallest = $joinedIndex++;
				}
				$weights[$node] += $weights[$smallest];
				$parents[$smallest] = $node;
			}
		}
		
		// how many codes there are of every length
		$depths = LowEntry::createArray($nodes, 0);
		$lengthCounts = LowEntry::createArray($maxBits + 1, 0);
		$space = 0; // of all codes together, there is room for 1 << maxBits
		for($node = $nodes - 2; $node >= 0; $node--)
		{
			$depths[$node] = $depths[$parents[$node]] + 1;
			if($node < $used)
			{
				$length = \min($depths[$node], $maxBits);
				$lengthCounts[$length]++;
				$space += 1 << ($maxBits - $length);
			}
		}
		
		// codes that were too long have been made shorter, which takes more room than there is: others have to become longer
		while($space > (1 << $maxBits))
		{
			$length = $maxBits - 1;
			while($lengthCounts[$length] == 0)
			{
				$length--;
			}
			$lengthCounts[$length]--;
			$lengthCounts[$length + 1] += 2;
			$lengthCounts[$maxBits]--;
			$space--;
		}
		
		// the symbols that are used the least get the longest codes
		$lengths = LowEntry::createArray(\count($counts), 0);
		$index = 0;
		for($length = $maxBits; $length > 0; $length--)
		{
			for($i = $lengthCounts[$length]; $i > 0; $i--)
			{
				$lengths[$sorted[$index++] & 0x1ff] = $length;
			}
		}
		return $lengths;
	}
	
	/**
	 * Gives the codes for the given lengths, with their bits the other way around, because Huffman codes start with their highest bit.
	 *
	 * @param int[] $lengths
	 *
	 * @return int[]
	 */
	public static function codes($lengths)
	{
		$next = LowEntry::createArray(self::MAX_BITS + 2, 0);
		foreach($lengths as $length)
		{
			$next[$length + 1]++;
		}
		$next[1] = 0;
		for($bits = 1; $bits <= self::MAX_BITS; $bits++)
		{
			$next[$bits] = ($next[$bits - 1] + $next[$bits]) << 1;
		}
		
		$codes = LowEntry::createArray(\count($lengths), 0);
		foreach($lengths as $symbol => $length)
		{
			if($length > 0)
			{
				$code = $next[$length]++;
				$reversed = 0;
				for($i = 0; $i < $length; $i++)
				{
					$reversed = ($reversed << 1) | ($code & 1);
					$code >>= 1;
				}
				$codes[$symbol] = $reversed;
			}
		}
		return $codes;
	}
}
