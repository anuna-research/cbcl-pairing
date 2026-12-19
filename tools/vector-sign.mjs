// Deterministic FIPS 204 signing for public interoperability fixtures only.
import { readFileSync } from 'node:fs';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const [seed, data] = JSON.parse(readFileSync(0, 'utf8'));
const message = Buffer.from(data, 'hex');
const { publicKey, secretKey } = ml_dsa87.keygen(Buffer.from(seed, 'hex'));
const signature = ml_dsa87.sign(message, secretKey, { extraEntropy: false });
if (!ml_dsa87.verify(signature, message, publicKey)) throw Error('Invalid vector signature');
console.log(JSON.stringify([publicKey, signature].map(bytes => Buffer.from(bytes).toString('hex'))));
