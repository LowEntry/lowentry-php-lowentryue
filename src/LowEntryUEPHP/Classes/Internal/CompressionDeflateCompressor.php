<?php

namespace LowEntryUEPHP\Classes\Internal;

use LowEntryUEPHP\LowEntry;


/**
 * Part of CompressionDeflate.
 */
class CompressionDeflateCompressor
{
	/** @var int[] Byte array */
	private $data;
	/** @var int */
	private $dataLength;
	/** @var int[] Byte array */
	private $out = [];
	/** @var int */
	private $bitBuffer = 0;
	/** @var int */
	private $bitCount = 0;
	
	// the first 3 bytes of every place are in a table, together with the place before that had the same (place + 1, 0 means that there is none)
	private $hashShift = 0;
	private $previousMask = 0;
	private $latest = [];
	private $previous = [];
	
	/** @var int[] a byte, or (length << 16) | distance */
	private $tokens = [];
	private $tokenCount = 0;
	private $literalCounts;
	private $distanceCounts;
	
	
	/**
	 * @param int[] $data Byte array
	 */
	public function __construct($data)
	{
		$this->data = $data;
		$this->dataLength = \count($data);
		$this->literalCounts = LowEntry::createArray(CompressionDeflate::LITERAL_COUNT, 0);
		$this->distanceCounts = LowEntry::createArray(CompressionDeflate::DISTANCE_COUNT, 0);
	}
	
	
	/**
	 * @param bool $findSequences
	 *
	 * @return int[] Byte array
	 */
	public function compress($findSequences)
	{
		$dataLength = $this->dataLength;
		$blockStart = 0;
		$position = 0;
		$match = -1; // not searched yet
		
		if($findSequences)
		{
			$hashBits = 8;
			while(($hashBits < 15) && ((1 << $hashBits) < $dataLength))
			{
				$hashBits++;
			}
			$this->hashShift = 32 - $hashBits;
			$this->previousMask = (1 << $hashBits) - 1;
			$this->latest = LowEntry::createArray(1 << $hashBits, 0);
			$this->previous = LowEntry::createArray(1 << $hashBits, 0);
		}
		
		while($position < $dataLength)
		{
			if($this->tokenCount == CompressionDeflate::MAX_BLOCK_TOKENS)
			{
				$this->writeBlock($blockStart, $position, false);
				$blockStart = $position;
			}
			
			if(!$findSequences)
			{
				$this->addLiteral($position);
				$position++;
				continue;
			}
			
			if($match < 0)
			{
				$match = $this->findMatch($position);
				$this->remember($position);
			}
			$length = $match >> 16;
			if($length < CompressionDeflate::MIN_MATCH)
			{
				$this->addLiteral($position);
				$position++;
				$match = -1;
				continue;
			}
			
			$next = $position + 1;
			if(($length < CompressionDeflate::LAZY_MATCH) && ($next < $dataLength))
			{
				$nextMatch = $this->findMatch($next);
				$this->remember($next);
				if(($nextMatch >> 16) > $length)
				{
					$this->addLiteral($position);
					$position++;
					$match = $nextMatch;
					continue;
				}
				$next++;
			}
			
			$this->addMatch($length, $match & 0xffff);
			$position += $length;
			while($next < $position)
			{
				$this->remember($next);
				$next++;
			}
			$match = -1;
		}
		
		$this->writeBlock($blockStart, $position, true);
		if($this->bitCount > 0)
		{
			$this->out[] = $this->bitBuffer;
		}
		return $this->out;
	}
	
	
	private function hash($position)
	{
		$bytes = ($this->data[$position] << 16) | ($this->data[$position + 1] << 8) | $this->data[$position + 2];
		return (($bytes * 0x9e3779b1) & 0xffffffff) >> $this->hashShift;
	}
	
	private function remember($position)
	{
		if(($position + CompressionDeflate::MIN_MATCH) <= $this->dataLength)
		{
			$hash = $this->hash($position);
			$this->previous[$position & $this->previousMask] = $this->latest[$hash];
			$this->latest[$hash] = $position + 1;
		}
	}
	
	/** Returns (length << 16) | distance, or 0 */
	private function findMatch($position)
	{
		$data = $this->data;
		$maxLength = \min(CompressionDeflate::MAX_MATCH, $this->dataLength - $position);
		if($maxLength < CompressionDeflate::MIN_MATCH)
		{
			return 0;
		}
		
		$bestLength = CompressionDeflate::MIN_MATCH - 1;
		$bestDistance = 0;
		$candidate = $this->latest[$this->hash($position)] - 1;
		for($tries = CompressionDeflate::MAX_TRIES; ($tries > 0) && ($candidate >= 0) && (($position - $candidate) <= CompressionDeflate::WINDOW_SIZE); $tries--)
		{
			if($data[$candidate + $bestLength] == $data[$position + $bestLength])
			{
				$length = 0;
				while(($length < $maxLength) && ($data[$candidate + $length] == $data[$position + $length]))
				{
					$length++;
				}
				if($length > $bestLength)
				{
					$bestLength = $length;
					$bestDistance = $position - $candidate;
					if($length == $maxLength)
					{
						break;
					}
				}
			}
			$candidate = $this->previous[$candidate & $this->previousMask] - 1;
		}
		
		if(($bestDistance == 0) || (($bestLength == CompressionDeflate::MIN_MATCH) && ($bestDistance > CompressionDeflate::MAX_DISTANCE_OF_MIN_MATCH)))
		{
			return 0;
		}
		return ($bestLength << 16) | $bestDistance;
	}
	
	
	private static function log2($value)
	{
		$log = 0;
		while($value > 1)
		{
			$value >>= 1;
			$log++;
		}
		return $log;
	}
	
	private static function lengthCode($length)
	{
		$value = $length - CompressionDeflate::MIN_MATCH;
		if($value < 8)
		{
			return $value;
		}
		if($length == CompressionDeflate::MAX_MATCH)
		{
			return 28;
		}
		$log = self::log2($value);
		return (($log - 1) << 2) + (($value >> ($log - 2)) & 3);
	}
	
	private static function distanceCode($distance)
	{
		$value = $distance - 1;
		if($value < 4)
		{
			return $value;
		}
		$log = self::log2($value);
		return ($log << 1) + (($value >> ($log - 1)) & 1);
	}
	
	private function addLiteral($position)
	{
		$literal = $this->data[$position];
		$this->tokens[$this->tokenCount++] = $literal;
		$this->literalCounts[$literal]++;
	}
	
	private function addMatch($length, $distance)
	{
		$this->tokens[$this->tokenCount++] = ($length << 16) | $distance;
		$this->literalCounts[CompressionDeflate::END_OF_BLOCK + 1 + self::lengthCode($length)]++;
		$this->distanceCounts[self::distanceCode($distance)]++;
	}
	
	
	/** The first bit goes into the lowest bit */
	private function writeBits($value, $count)
	{
		$this->bitBuffer |= $value << $this->bitCount;
		$this->bitCount += $count;
		while($this->bitCount >= 8)
		{
			$this->out[] = $this->bitBuffer & 0xff;
			$this->bitBuffer >>= 8;
			$this->bitCount -= 8;
		}
	}
	
	private function writeBlock($start, $end, $last)
	{
		$this->literalCounts[CompressionDeflate::END_OF_BLOCK] = 1;
		$literalLengths = CompressionDeflate::codeLengths($this->literalCounts, CompressionDeflate::MAX_BITS);
		$distanceLengths = CompressionDeflate::codeLengths($this->distanceCounts, CompressionDeflate::MAX_BITS);
		
		$literalCount = CompressionDeflate::LITERAL_COUNT;
		while(($literalCount > 257) && ($literalLengths[$literalCount - 1] == 0))
		{
			$literalCount--;
		}
		$distanceCount = CompressionDeflate::DISTANCE_COUNT;
		while(($distanceCount > 1) && ($distanceLengths[$distanceCount - 1] == 0))
		{
			$distanceCount--;
		}
		
		$packed = self::packLengths(\array_merge(\array_slice($literalLengths, 0, $literalCount), \array_slice($distanceLengths, 0, $distanceCount)));
		$packedCounts = LowEntry::createArray(CompressionDeflate::LENGTH_CODE_COUNT, 0);
		foreach($packed as $item)
		{
			$packedCounts[$item & 0xff]++;
		}
		$packedLengths = CompressionDeflate::codeLengths($packedCounts, CompressionDeflate::MAX_LENGTH_CODE_BITS);
		$packedCount = CompressionDeflate::LENGTH_CODE_COUNT;
		while(($packedCount > 4) && ($packedLengths[CompressionDeflate::$LENGTH_CODE_ORDER[$packedCount - 1]] == 0))
		{
			$packedCount--;
		}
		
		$fixedLiteralLengths = CompressionDeflate::fixedLiteralLengths();
		$fixedDistanceLengths = \array_fill(0, CompressionDeflate::DISTANCE_COUNT, 5);
		$dynamicSize = 14 + ($packedCount * 3) + self::size($packedCounts, $packedLengths) + ($packedCounts[16] * 2) + ($packedCounts[17] * 3) + ($packedCounts[18] * 7) + self::size($this->literalCounts, $literalLengths) + self::size($this->distanceCounts, $distanceLengths);
		$fixedSize = self::size($this->literalCounts, $fixedLiteralLengths) + self::size($this->distanceCounts, $fixedDistanceLengths);
		$extraSize = 0;
		foreach(CompressionDeflate::$LENGTH_EXTRA as $i => $extra)
		{
			$extraSize += $this->literalCounts[CompressionDeflate::END_OF_BLOCK + 1 + $i] * $extra;
		}
		foreach(CompressionDeflate::$DISTANCE_EXTRA as $i => $extra)
		{
			$extraSize += $this->distanceCounts[$i] * $extra;
		}
		
		// stored: 3 bits, the rest of that byte, and 32 bits for the size
		$storedParts = \max(1, (int) \ceil(($end - $start) / CompressionDeflate::MAX_STORED_SIZE));
		$storedSize = (($end - $start) * 8) + ($storedParts * 40) - 5 + ((13 - $this->bitCount) & 7);
		
		if($storedSize < (3 + \min($dynamicSize, $fixedSize) + $extraSize))
		{
			$this->writeStored($start, $end, $last);
		}
		elseif($fixedSize <= $dynamicSize)
		{
			$this->writeBits($last ? 1 : 0, 1);
			$this->writeBits(1, 2);
			$this->writeTokens($fixedLiteralLengths, $fixedDistanceLengths);
		}
		else
		{
			$this->writeBits($last ? 1 : 0, 1);
			$this->writeBits(2, 2);
			$this->writeBits($literalCount - 257, 5);
			$this->writeBits($distanceCount - 1, 5);
			$this->writeBits($packedCount - 4, 4);
			for($i = 0; $i < $packedCount; $i++)
			{
				$this->writeBits($packedLengths[CompressionDeflate::$LENGTH_CODE_ORDER[$i]], 3);
			}
			$packedCodes = CompressionDeflate::codes($packedLengths);
			foreach($packed as $item)
			{
				$symbol = $item & 0xff;
				$this->writeBits($packedCodes[$symbol], $packedLengths[$symbol]);
				if($symbol >= 16)
				{
					$this->writeBits($item >> 8, ($symbol == 16) ? 2 : (($symbol == 17) ? 3 : 7));
				}
			}
			$this->writeTokens($literalLengths, $distanceLengths);
		}
		
		$this->tokenCount = 0;
		$this->literalCounts = LowEntry::createArray(CompressionDeflate::LITERAL_COUNT, 0);
		$this->distanceCounts = LowEntry::createArray(CompressionDeflate::DISTANCE_COUNT, 0);
	}
	
	private function writeStored($start, $end, $last)
	{
		do
		{
			$size = \min($end - $start, CompressionDeflate::MAX_STORED_SIZE);
			$this->writeBits(($last && (($start + $size) == $end)) ? 1 : 0, 1);
			$this->writeBits(0, 2);
			if($this->bitCount > 0)
			{
				$this->writeBits(0, 8 - $this->bitCount);
			}
			$this->writeBits($size, 16);
			$this->writeBits($size ^ 0xffff, 16);
			for($i = 0; $i < $size; $i++)
			{
				$this->out[] = $this->data[$start + $i];
			}
			$start += $size;
		}
		while($start < $end);
	}
	
	private function writeTokens($literalLengths, $distanceLengths)
	{
		$literalCodes = CompressionDeflate::codes($literalLengths);
		$distanceCodes = CompressionDeflate::codes($distanceLengths);
		for($i = 0; $i < $this->tokenCount; $i++)
		{
			$token = $this->tokens[$i];
			if($token < 256)
			{
				$this->writeBits($literalCodes[$token], $literalLengths[$token]);
				continue;
			}
			
			$length = $token >> 16;
			$code = self::lengthCode($length);
			$this->writeBits($literalCodes[CompressionDeflate::END_OF_BLOCK + 1 + $code], $literalLengths[CompressionDeflate::END_OF_BLOCK + 1 + $code]);
			$this->writeBits($length - CompressionDeflate::$LENGTH_BASE[$code], CompressionDeflate::$LENGTH_EXTRA[$code]);
			
			$distance = $token & 0xffff;
			$code = self::distanceCode($distance);
			$this->writeBits($distanceCodes[$code], $distanceLengths[$code]);
			$this->writeBits($distance - CompressionDeflate::$DISTANCE_BASE[$code], CompressionDeflate::$DISTANCE_EXTRA[$code]);
		}
		$this->writeBits($literalCodes[CompressionDeflate::END_OF_BLOCK], $literalLengths[CompressionDeflate::END_OF_BLOCK]);
	}
	
	private static function size($counts, $lengths)
	{
		$size = 0;
		foreach($counts as $i => $count)
		{
			$size += $count * $lengths[$i];
		}
		return $size;
	}
	
	
	/** Lengths that are the same after each other are written as one: 16 repeats the one before 3 to 6 times, 17 and 18 are 3 to 10 and 11 to 138 times 0. Returns symbol | (extra bits << 8) */
	private static function packLengths($lengths)
	{
		$packed = [];
		$lengthsCount = \count($lengths);
		$i = 0;
		while($i < $lengthsCount)
		{
			$length = $lengths[$i];
			$repeats = 1;
			while((($i + $repeats) < $lengthsCount) && ($lengths[$i + $repeats] == $length))
			{
				$repeats++;
			}
			$i += $repeats;
			
			if($length == 0)
			{
				while($repeats >= 11)
				{
					$part = \min($repeats, 138);
					$packed[] = 18 | (($part - 11) << 8);
					$repeats -= $part;
				}
				if($repeats >= 3)
				{
					$packed[] = 17 | (($repeats - 3) << 8);
					$repeats = 0;
				}
			}
			else
			{
				$packed[] = $length;
				$repeats--;
				while($repeats >= 3)
				{
					$part = \min($repeats, 6);
					$packed[] = 16 | (($part - 3) << 8);
					$repeats -= $part;
				}
			}
			while($repeats > 0)
			{
				$packed[] = $length;
				$repeats--;
			}
		}
		return $packed;
	}
}
