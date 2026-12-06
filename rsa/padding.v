module rsa

import rand
import hash
import crypto.subtle

fn rsa_pkcs1_type_1_pad(em_len int, msg []u8) ![]u8 {
	if msg.len > em_len - 11 {
		return ErrMessageTooLong{}
	}

	// EM = 0x00 || 0x01 || PS || 0x00 || M
	mut em := []u8{len: em_len}
	em[1] = 1

	for i := 2; i < em_len - msg.len - 1; i++ {
		em[i] = 0xff
	}

	em[em.len - msg.len - 1] = 0
	copy(mut em[em.len - msg.len..], msg)

	return em
}

fn rsa_pkcs1_type_1_unpad(k int, em []u8) ![]u8 {
	if k < 11 {
		return ErrDecryption{}
	}

	if em[0] != 0 || (em[1] != 0 && em[1] != 1) {
		return error('v-rsa: Invalid header')
	}

	mut i := 2
	for i < em.len {
		if em[i] != 0xff {
			if em[i] == 0 {
				break
			}
		}

		i += 1
	}

	i += 1

	if i == em.len {
		return []
	}

	if i - 1 < 8 {
		return error('v-rsa: Inconsistent')
	}

	return em[i..]
}

fn rsa_pkcs1_type_2_pad(mut random rand.PRNG, em_len int, msg []u8) ![]u8 {
	if msg.len > em_len - 11 {
		return ErrMessageTooLong{}
	}

	// EM = 0x00 || 0x02 || PS || 0x00 || M
	mut em := []u8{len: em_len}
	em[1] = 2

	mut ps := []u8{len: (em.len - msg.len - 3)}
	mut mm := []u8{len: msg.len}

	non_zero_random_bytes(mut ps, mut random)

	em[em.len - msg.len - 1] = 0

	copy(mut mm, msg)

	copy(mut em[2..(em.len - msg.len - 1)], ps)
	copy(mut em[(em.len - msg.len)..], mm)

	return em
}

fn rsa_pkcs1_type_2_unpad(k int, em []u8) ![]u8 {
	if k < 11 {
		return ErrDecryption{}
	}

	valid, out, index := rsa_pkcs1_type_2_unpad_internal(em)!
	if valid == 0 {
		return ErrDecryption{}
	}

	return out[index..]
}

fn rsa_pkcs1_type_2_unpad_internal(em []u8) !(int, []u8, int) {
	first_byte_zero := subtle.constant_time_byte_eq(em[0], 0)
	second_byte_two := subtle.constant_time_byte_eq(em[1], 2)

	// The remainder of the plaintext must be a string of non-zero random
	// octets, followed by a 0, followed by the message.
	//   lookingForIndex: 1 iff we are still looking for the zero.
	//   index: the offset of the first zero u8.
	mut looking_for_index := 1

	mut index := 0
	for i := 2; i < em.len; i++ {
		equals0 := subtle.constant_time_byte_eq(em[i], 0)

		index = subtle.constant_time_select(looking_for_index & equals0, i, index)
		looking_for_index = subtle.constant_time_select(equals0, 0, looking_for_index)
	}

	// The PS padding must be at least 8 bytes long, and it starts two
	// bytes into em.
	valid_ps := subtle.constant_time_less_or_eq(2 + 8, index)

	valid := first_byte_zero & second_byte_two & (~looking_for_index & 1) & valid_ps
	real_index := subtle.constant_time_select(valid, index + 1, 0)

	return valid, em, real_index
}

fn rsa_oaep_pad(mut h hash.Hash, mut mgf_h hash.Hash, mut random rand.PRNG, em_len int, msg []u8, label []u8) ![]u8 {
	hash_size := h.size()
	if msg.len > em_len - 2 * hash_size - 2 {
		return ErrMessageTooLong{}
	}

	h.reset()
	h.write(label)!
	l_hash := h.sum([])

	mut em := []u8{len: em_len}
	mut seed := []u8{len: hash_size}
	mut db := []u8{len: em_len - (1 + hash_size)}

	copy(mut db[0..hash_size], l_hash)
	db[db.len - msg.len - 1] = 1
	copy(mut db[db.len - msg.len..], msg)

	rand_read_full(mut random, mut seed)

	mgf1_xor(mut db, mut mgf_h, seed)!
	mgf1_xor(mut seed, mut mgf_h, db)!

	copy(mut em[1..1 + hash_size], seed)
	copy(mut em[1 + hash_size..], db)

	return em
}

fn rsa_oaep_unpad(mut h hash.Hash, mut mgf_h hash.Hash, k int, em []u8, label []u8) ![]u8 {
	hash_size := h.size()

	if em.len > k || k < hash_size * 2 + 2 {
		return ErrDecryption{}
	}

	h.reset()
	h.write(label)!
	l_hash := h.sum([])

	first_byte_is_zero := subtle.constant_time_byte_eq(em[0], 0)

	mut seed := em[1..hash_size + 1].clone()
	mut db := em[hash_size + 1..].clone()

	mgf1_xor(mut seed, mut mgf_h, db)!
	mgf1_xor(mut db, mut mgf_h, seed)!

	l_hash2 := db[0..hash_size].clone()

	l_hash2_good := subtle.constant_time_compare(l_hash, l_hash2)

	mut looking_for_index := int(1)
	mut index := int(0)
	mut invalid := int(0)

	rest := db[hash_size..].clone()

	for i := 0; i < rest.len; i++ {
		equals0 := subtle.constant_time_byte_eq(rest[i], 0)
		equals1 := subtle.constant_time_byte_eq(rest[i], 1)

		index = subtle.constant_time_select(looking_for_index & equals1, i, index)
		looking_for_index = subtle.constant_time_select(equals1, 0, looking_for_index)
		invalid = subtle.constant_time_select(looking_for_index & ~equals0, 1, invalid)
	}

	if first_byte_is_zero & l_hash2_good & ~invalid & ~looking_for_index != 1 {
		return ErrDecryption{}
	}

	return rest[index + 1..]
}

fn rsa_x931_pad(em_len int, msg []u8) ![]u8 {
	mut em := []u8{len: em_len}

	j := em_len - msg.len - 2
	if j < 0 {
		return error('v-rsa: Msg too large')
	}

	if j == 0 {
		em[0] = 0x6a
	} else {
		em[0] = 0x6b
		if j > 1 {
			for i := 1; i < j; i++ {
				em[i] = 0xbb
			}
		}
		em[j] = 0xba
	}

	copy(mut em[em.len - msg.len - 1..], msg)
	em[em.len - 1] = 0xcc

	return em
}

fn rsa_x931_unpad(k int, em []u8) ![]u8 {
	if k < 2 {
		return ErrDecryption{}
	}

	mut i := 0
	mut j := 0

	if em[0] != 0x6a && em[0] != 0x6b {
		return error('v-rsa: Invalid Header')
	}

	if em[0] == 0x6b {
		j = em.len - 3

		i = 0
		for ; i < j; i += 1 {
			if em[i + 1] == 0xba {
				break
			}

			if em[i + 1] != 0xbb {
				return error('v-rsa: Invalid Padding')
			}
		}

		j -= i
	} else {
		j = em.len - 2
	}

	if em[em.len - 1] != 0xcc {
		return error('v-rsa: Invalid Trailer')
	}

	return em[em.len - j - 1..em.len - 1]
}

// rsa_sslv23_pad pads msg into em using SSLv23-style / PKCS#1v1.5-like structure:
// em must have length equal to the RSA modulus size (in bytes).
// PS length must be >= 8.
fn rsa_sslv23_pad(mut random rand.PRNG, em_len int, msg []u8) ![]u8 {
	mlen := msg.len
	if mlen > em_len-11 {
		return error("v-rsa: message too long for key size")
	}

	// em = 0x00 || 0x02 || PS (non-zero random) || 0x00 || msg
	mut em := []u8{len: em_len}

	// leading zero
	em[0] = 0x00
	// block type 2
	em[1] = 0x02

	ps_len := em_len - 3 - 8 - mlen
	if ps_len < 0 {
		return error("v-rsa: invalid padding length")
	}

	mut ps := []u8{len: ps_len}

	// fill PS with non-zero random bytes
	non_zero_random_bytes(mut ps, mut random)

	copy(mut em[2 .. 2+ps_len], ps)

	for i := 0; i < 8; i++ {
		em[ps_len+2+i] = 0x03
	}

	em[ps_len+10] = 0x00
	copy(mut em[ps_len+11..], msg)

	return em
}

fn rsa_sslv23_unpad(k int, em []u8) ![]u8 {
	if k < 11 {
		return ErrDecryption{}
	}

	if em.len < 11 {
		return error("v-rsa: em too small")
	}

	// If leading zero present, skip it
	if em[0] != 0x00 {
		return error("v-rsa: em type is not 0x00")
	}

	if em[1] != 0x02 {
		return error("v-rsa: em type is not 0x02")
	}

	// find separator 0x00
	mut i := 2
	for ; i < em.len; i++ {
		if em[i] == 0x00 {
			break
		}
	}
	if i == em.len {
		return error("v-rsa: separator 0x00 not found")
	}

	ps_len := i - 2
	if ps_len < 8 {
		return error("v-rsa: padding too short")
	}

	for j := i - 8; j < i; j++ {
		if em[j] != 0x03 {
			return ErrDecryption{}
		}
	}

	// message starts at i+1
	mut msg := []u8{len: em.len-(i+1)}
	copy(mut msg, em[i+1..])

	return msg
}

fn rsa_no_pad(em_len int, msg []u8) ![]u8 {
	if msg.len > em_len {
		return error('v-rsa: Msg Too Large For Key Size')
	}
	if msg.len < em_len {
		return error('v-rsa: Msg Too Small For Key Size')
	}

	return msg
}

fn rsa_no_unpad(k int, em []u8) ![]u8 {
	if em.len != k {
		return ErrDecryption{}
	}

	return em
}
