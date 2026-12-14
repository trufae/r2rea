# JavaScript recovery fixture sources

The seven JavaScript files in [bundles.json](../../../../scripts/fixtures/javascript-recovery/bundles.json)
are the recorded outputs of esbuild 0.25.10 and webpack 5.101.3 on these inputs.
The verifier stages their exact bytes, including the minified syntax and
webpack runtime, shared, entry and lazy chunks.

The [original generation recipe](https://github.com/trufae/r2rea/blob/6e71540b8ac5b75d05af42c17917810fa1d18034/scripts/fixtures/javascript-recovery/build.mjs)
records the compiler options and original source paths used for this capture.
