<?php

namespace LowEntryUEPHP\Classes\Internal;

use LowEntryUEPHP\LowEntry;


/**
 * Part of CompressionDeflate.
 */
class CompressionDeflateDecompressor
{
	/** @var int[] Byte array */
	private $data;
	/** @var int */
	private $dataLength;
	/** @var int */
	private $maxLength;
	/** @var int[] Byte array */
	private $out = [];
	/** @var int */
	private $outLength = 0;
	/** @var int */
	private $position = 0;
	/** @var int */
	private $bitBuffer = 0;
	/** @var int */
	private $bitCount = 0;
	
	
	/**
	 * @param int[] $data Byte array
	 * @param int $maxSize 0 means that there is no limit
	 */
	public function __construct($data, $maxSize)
	{
		$this->maxLength = ($maxSize > 0) ? $maxSize : \PHP_INT_MAX;
		$this->data = $data;
		$this->dataLength = \count($data);
	}
	
	
	/**
	 * @return int[]|null Byte array
	 */
	public function decompress()
	{
		while(true)
		{
			$last = $this->readBits(1);
			$type = $this->readBits(2);
			if($type == 0)
			{
				$success = $this->readStored();
			}
			elseif($type == 1)
			{
				// the last 2 distances can't be used, but do take room
				$success = $this->readTokens(new CompressionDeflateCodes(CompressionDeflate::fixedLiteralLengths(), false), new CompressionDeflateCodes(\array_fill(0, 32, 5), false));
			}
			elseif($type == 2)
			{
				$success = $this->readDynamic();
			}
			else
			{
				$success = false; // unknown, or there is no data anymore
			}
			if(!$success)
			{
				return null;
			}
			if($last == 1)
			{
				// bytes that weren't read don't belong to it
				return ((($this->bitCount >> 3) + ($this->dataLength - $this->position)) == 0) ? $this->out : null;
			}
		}
		return null;
	}
	
	
	/** Makes sure that there are enough bits for a code, or all that are left */
	private function fill()
	{
		while(($this->bitCount < 16) && ($this->position < $this->dataLength))
		{
			$this->bitBuffer |= ($this->data[$this->position++] & 0xff) << $this->bitCount;
			$this->bitCount += 8;
		}
	}
	
	/** Returns -1 if there aren't enough bits, count is at most 16 */
	private function readBits($count)
	{
		$this->fill();
		if($this->bitCount < $count)
		{
			return -1;
		}
		$value = $this->bitBuffer & ((1 << $count) - 1);
		$this->bitBuffer >>= $count;
		$this->bitCount -= $count;
		return $value;
	}
	
	/** Returns -1 if there is no such code */
	private function readSymbol(CompressionDeflateCodes $codes)
	{
		$this->fill();
		$fast = $codes->fast[$this->bitBuffer & ((1 << CompressionDeflateCodes::FAST_BITS) - 1)];
		if($fast > 0)
		{
			$length = $fast & 15;
			if($length > $this->bitCount)
			{
				return -1;
			}
			$this->bitBuffer >>= $length;
			$this->bitCount -= $length;
			return $fast >> 4;
		}
		
		$code = 0;
		$first = 0;
		$index = 0;
		for($length = 1; ($length <= CompressionDeflate::MAX_BITS) && ($length <= $this->bitCount); $length++)
		{
			$code |= ($this->bitBuffer >> ($length - 1)) & 1;
			$count = $codes->lengthCounts[$length];
			if(($code - $first) < $count)
			{
				$this->bitBuffer >>= $length;
				$this->bitCount -= $length;
				return $codes->symbols[$index + ($code - $first)];
			}
			$index += $count;
			$first = ($first + $count) << 1;
			$code <<= 1;
		}
		return -1;
	}
	
	
	private function readStored()
	{
		// starts at a whole byte
		$this->readBits($this->bitCount & 7);
		$size = $this->readBits(16);
		$check = $this->readBits(16);
		if(($size < 0) || ($check < 0) || ($size != ($check ^ 0xffff)))
		{
			return false;
		}
		
		// whole bytes that were read already
		$this->position -= $this->bitCount >> 3;
		$this->bitBuffer = 0;
		$this->bitCount = 0;
		
		if(($size > ($this->dataLength - $this->position)) || !$this->hasRoom($size))
		{
			return false;
		}
		for($i = 0; $i < $size; $i++)
		{
			$this->out[$this->outLength++] = $this->data[$this->position++];
		}
		return true;
	}
	
	private function hasRoom($count)
	{
		return $count <= ($this->maxLength - $this->outLength);
	}
	
	private function readDynamic()
	{
		$literalCount = $this->readBits(5) + 257;
		$distanceCount = $this->readBits(5) + 1;
		$packedCount = $this->readBits(4) + 4;
		if(($literalCount < 257) || ($literalCount > CompressionDeflate::LITERAL_COUNT) || ($distanceCount < 1) || ($distanceCount > CompressionDeflate::DISTANCE_COUNT) || ($packedCount < 4))
		{
			return false;
		}
		
		$packedLengths = LowEntry::createArray(CompressionDeflate::LENGTH_CODE_COUNT, 0);
		for($i = 0; $i < $packedCount; $i++)
		{
			$length = $this->readBits(3);
			if($length < 0)
			{
				return false;
			}
			$packedLengths[CompressionDeflate::$LENGTH_CODE_ORDER[$i]] = $length;
		}
		$packed = new CompressionDeflateCodes($packedLengths, false);
		if(!$packed->valid)
		{
			return false;
		}
		
		$lengths = [];
		$count = 0;
		while($count < ($literalCount + $distanceCount))
		{
			$symbol = $this->readSymbol($packed);
			if($symbol < 0)
			{
				return false;
			}
			if($symbol < 16)
			{
				$lengths[$count++] = $symbol;
				continue;
			}
			
			if(($symbol == 16) && ($count == 0))
			{
				return false; // there is nothing to repeat
			}
			$length = ($symbol == 16) ? $lengths[$count - 1] : 0;
			$extra = $this->readBits(($symbol == 16) ? 2 : (($symbol == 17) ? 3 : 7));
			$repeats = $extra + (($symbol == 18) ? 11 : 3);
			if(($extra < 0) || ($repeats > (($literalCount + $distanceCount) - $count)))
			{
				return false;
			}
			for($i = 0; $i < $repeats; $i++)
			{
				$lengths[$count++] = $length;
			}
		}
		if($lengths[CompressionDeflate::END_OF_BLOCK] == 0)
		{
			return false;
		}
		
		$literals = new CompressionDeflateCodes(\array_slice($lengths, 0, $literalCount), true);
		$distances = new CompressionDeflateCodes(\array_slice($lengths, $literalCount), true);
		return $literals->valid && $distances->valid && $this->readTokens($literals, $distances);
	}
	
	private function readTokens(CompressionDeflateCodes $literals, CompressionDeflateCodes $distances)
	{
		while(true)
		{
			$symbol = $this->readSymbol($literals);
			if($symbol < 0)
			{
				return false;
			}
			if($symbol < CompressionDeflate::END_OF_BLOCK)
			{
				if(!$this->hasRoom(1))
				{
					return false;
				}
				$this->out[$this->outLength++] = $symbol;
				continue;
			}
			if($symbol == CompressionDeflate::END_OF_BLOCK)
			{
				return true;
			}
			
			$code = $symbol - (CompressionDeflate::END_OF_BLOCK + 1);
			if($code >= \count(CompressionDeflate::$LENGTH_BASE))
			{
				return false;
			}
			$extra = $this->readBits(CompressionDeflate::$LENGTH_EXTRA[$code]);
			if($extra < 0)
			{
				return false;
			}
			$length = CompressionDeflate::$LENGTH_BASE[$code] + $extra;
			
			$code = $this->readSymbol($distances);
			if(($code < 0) || ($code >= CompressionDeflate::DISTANCE_COUNT))
			{
				return false;
			}
			$extra = $this->readBits(CompressionDeflate::$DISTANCE_EXTRA[$code]);
			if($extra < 0)
			{
				return false;
			}
			$distance = CompressionDeflate::$DISTANCE_BASE[$code] + $extra;
			if(($distance > $this->outLength) || !$this->hasRoom($length))
			{
				return false;
			}
			
			// one by one, because it can overlap: a distance of 1 repeats the last byte
			for($i = 0; $i < $length; $i++)
			{
				$this->out[$this->outLength] = $this->out[$this->outLength - $distance];
				$this->outLength++;
			}
		}
		return false;
	}
}
