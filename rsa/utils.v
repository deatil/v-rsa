module rsa

import rand
import math.big
import crypto.pem

pub fn bigint_copy(x big.Integer) big.Integer {
	return x + big.zero_int
}

pub fn bigint_bytes(x big.Integer, n int) []u8 {
	mut out := []u8{len: n}

	bytes, _ := x.bytes()
	copy(mut out[n - bytes.len..], bytes)

	return out
}

pub fn encode_pem(block_type string, data []u8) !string {
	b := pem.Block{
		block_type: block_type
		data:       data
	}

	pem_str := b.encode()!
	return pem_str
}

pub fn rand_prime(mut random rand.PRNG, bits int) !big.Integer {
	if bits < 2 {
		return error('v-rsa: prime size must be at least 2-bit')
	}

	mut b := u32(bits % 8)
	if b == 0 {
		b = 8
	}

	mut bytes := []u8{len: (bits + 7) / 8}
	mut p := big.Integer{}

	for {
		rand_read_full(mut random, mut bytes)

		bytes[0] &= u8(int(1 << b) - 1)

		if b >= 2 {
			bytes[0] |= u8(3 << (b - 2))
		} else {
			// Here b==1, because b cannot be zero.
			bytes[0] |= 1
			if bytes.len > 1 {
				bytes[1] |= 0x80
			}
		}
		// Make the value odd since an even number this large certainly isn't prime.
		bytes[bytes.len - 1] |= 1

		p = big.integer_from_bytes(bytes)
		if p.is_probably_prime(20) {
			break
		}
	}

	return p
}

pub fn rand_int(mut random rand.PRNG, max big.Integer) !big.Integer {
	if max.signum <= 0 {
		return error('v-rsa: argument to Int is <= 0')
	}

	mut n := max - big_one

	// bit_len is the maximum bit length needed to encode a value < max.
	bit_len := n.bit_len()
	if bit_len == 0 {
		// the only valid result is 0
		return big.Integer{}
	}

	// k is the maximum byte length needed to encode a value < max.
	k := (bit_len + 7) / 8

	// b is the number of bits in the most significant byte of max-1.
	mut b := u32(bit_len % 8)
	if b == 0 {
		b = 8
	}

	mut bytes := []u8{len: k}

	for {
		rand_read_full(mut random, mut bytes)

		// Clear bits in the first byte to increase the probability
		// that the candidate is < max.
		bytes[0] &= u8(int(1 << b) - 1)

		n = big.integer_from_bytes(bytes)
		if n < max {
			break
		}
	}

	return n
}

pub fn rand_read_full(mut random rand.PRNG, mut bytes []u8) {
	mut rng := &rand.PRNG(random)
	rng.read(mut bytes)
}

// non_zero_random_bytes fills the given slice with non-zero random octets.
pub fn non_zero_random_bytes(mut s []u8, mut random rand.PRNG) {
	rand_read_full(mut random, mut s)

	for i := 0; i < s.len; i++ {
		for s[i] == 0 {
			rand_read_full(mut random, mut s[i..i + 1])

			// In tests, the PRNG may return all zeros so we do
			// this to break the loop.
			s[i] ^= 0x42
		}
	}
}

pub fn find_bytes_index(data []u8, val u8) int {
	for i, item in data {
		if item == val {
			return i
		}
	}

	return -1
}
