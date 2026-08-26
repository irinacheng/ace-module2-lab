function isSafeCode(code: string): boolean {
  if (code.includes('[') || code.includes(']') || code.includes('`')) {
    return false;
  }

  // Remove whitespace
  let decoded = code.replace(/\s+/g, '');

  // Remove comments
  decoded = decoded.replace(/\/\/.*/g, '');
  decoded = decoded.replace(/\/\*[\s\S]*?\*\//g, '');

  // Collapse multiple backslashes
  decoded = decoded.replace(/\\+/g, '\\');

  try {
    // Replace \uXXXX
    decoded = decoded.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    // Replace \u{X...}
    decoded = decoded.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)));
    // Replace \xXX
    decoded = decoded.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    // Replace octal escapes
    decoded = decoded.replace(/\\([0-7]{1,3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)));
  } catch (e) {
    return false;
  }

  // After decoding, check for any remaining backslashes
  if (decoded.includes('\\')) {
    return false;
  }

  // Check function keyword casing: all occurrences of function (case-insensitive) must be exactly lowercase "function"
  const functionMatches = decoded.match(/[fF][uU][nN][cC][tT][iI][oO][nN]/g);
  if (functionMatches) {
    for (const m of functionMatches) {
      if (m !== 'function') {
        return false;
      }
    }
  }

  const bannedSubstrings = [
    'constructor',
    'prototype',
    '__proto__',
    'process',
    'require',
    'global',
    'child_process',
    'exec',
    'spawn',
    'mainmodule',
    'reflect',
    'eval',
    'import',
    'this',
    'object',
    'globalthis',
    'arguments',
    'symbol',
    'error',
    'regexp',
    'array',
    'string',
    'number',
    'boolean',
    'map',
    'set',
    'weakmap',
    'weakset',
    'proxy',
    'promise',
    'json',
    'math',
    'date'
  ];

  const lowerDecoded = decoded.toLowerCase();
  for (const banned of bannedSubstrings) {
    if (lowerDecoded.includes(banned)) {
      return false;
    }
  }

  return true;
}

// Test cases
const exploits = [
  "this.constructor.constructor('return process.mainModule.require(\"child_process\").execSync(\"id\").toString()')()",
  "this['constructor']['constructor']('return process')()",
  "this[\"constructor\"]",
  "t\\u0068is.constructor",
  "this.c\\u006fnstructor",
  "this.c\\\\u006fnstructor",
  "Function('return process')()",
  "FuNcTiOn('return process')()",
  "({}).constructor",
  "\"\".constructor",
  "[].constructor",
  "Reflect.get(Object, 'constructor')",
  "Object.keys(this)",
  "arguments[0]"
];

const valid = [
  "while(true){}",
  "for(var i=0; i<10; i++) {}",
  "function f() { try { f(); } catch(e) { f(); } } f();",
  "1 + 1",
  "console.log('hello')" // wait, is console.log safe? Yes, but console is not banned, which is fine
];

console.log("EXPLOITS (Should all be false):");
for (const e of exploits) {
  console.log(`${e} => ${isSafeCode(e)}`);
}

console.log("\nVALID (Should all be true):");
for (const v of valid) {
  console.log(`${v} => ${isSafeCode(v)}`);
}
