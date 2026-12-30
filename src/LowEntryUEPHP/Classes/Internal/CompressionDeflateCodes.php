<?php

namespace LowEntryUEPHP\Classes\Internal;

use LowEntryUEPHP\LowEntry;


/**
 * Part of CompressionDeflate, finds the symbols of Huffman codes.
 */
class CompressionDeflateCodes
{
	const FAST_BITS = 9;
	
	/** @var int[] For every possible next 9 bits: (symbol << 4) | length, or 0 if the code is longer than that */
	public $fast;
	
	/** @var int[] */
	public $lengthCounts;
	
	/** @var int[] */
	public $symbols = [];
	
	/** @var bool */
	public $valid;
	
	
	/**
	 * @param int[] $lengths
	 * @param bool  $canBeIncomplete
	 */
	public function __construct($lengths, $canBeIncomplete)
	{
		$fastSize = 1 << self::FAST_BITS;
		$this->fast = LowEntry::createArray($fastSize, 0);
		$this->lengthCounts = LowEntry::createArray(CompressionDeflate::MAX_BITS + 1, 0);
		$used = 0;
		foreach($lengths as $length)
		{
			if($length > 0)
			{
				$this->lengthCounts[$length]++;
				$used++;
			}
		}
		
		$space = 1;
		for($length = 1; ($length <= CompressionDeflate::MAX_BITS) && ($space >= 0); $length++)
		{
			$space = ($space << 1) - $this->lengthCounts[$length];
		}
		// only a single code of 1 bit, or none at all, is allowed to leave room
		$this->valid = ($space == 0) || (($space > 0) && $canBeIncomplete && ($used == $this->lengthCounts[1]));
		if(!$this->valid)
		{
			return;
		}
		
		$offsets = LowEntry::createArray(CompressionDeflate::MAX_BITS + 2, 0);
		for($length = 1; $length <= CompressionDeflate::MAX_BITS; $length++)
		{
			$offsets[$length + 1] = $offsets[$length] + $this->lengthCounts[$length];
		}
		$this->symbols = LowEntry::createArray($used, 0);
		$codes = CompressionDeflate::codes($lengths);
		foreach($lengths as $symbol => $length)
		{
			if($length > 0)
			{
				$this->symbols[$offsets[$length]++] = $symbol;
				for($i = $codes[$symbol]; ($length <= self::FAST_BITS) && ($i < $fastSize); $i += (1 << $length))
				{
					$this->fast[$i] = ($symbol << 4) | $length;
				}
			}
		}
	}
}
