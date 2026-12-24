# LowEntryUE for PHP

A PHP library for the [Low Entry Unreal Engine plugins](https://public.lowentry.com/files/LowEntryUE/php/). It has the same encryption, compression and byte functions as the plugins.

```
composer require lowentry/ue-php
```

Examples are in `src/LowEntryUEPHP/Examples`.

## Coming from ue4-php

This library was called `lowentry/ue4-php` up to version 1.2.0. Change it in your `composer.json`, and replace `LowEntryUE4PHP` with `LowEntryUEPHP` in your code. Encrypted and compressed data stays compatible.

## Testing

`php tests/run.php`

## Releasing

Write the notes in `RELEASE_NOTES.md`, and run the "Release" workflow on GitHub with the new version. Packagist and the page on public.lowentry.com take it from there.
