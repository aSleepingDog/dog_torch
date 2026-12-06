#include "math/number_theory.h"

namespace NSROOT = dog_torch::math::number_theory;
using BigUInt = dog_torch::math::number::BigUnsignedInteger;

NSROOT::vec64 NSROOT::v_remainder_2_power(const vec64& a, uint64_t n)
{
	if (n == 0) return { 0 };
	uint64_t n_len = n / 64;
	uint64_t n_bit = n % 64;
	if (n_bit == 0)
	{
		return vec64(a.begin(), a.begin() + n_len);
	}
	if (a.size() <= n_len)
	{
		return a;
	}
	n_len += 1;
	vec64 r(a.begin(), a.begin() + n_len);
	r.back() &= 0xFFFFFFFFFFFFFFFF >> (64 - n_bit);
	return r;
}
NSROOT::BigUInt NSROOT::remainder_2_power(const BigUInt& a, uint64_t n)
{
	if (n == 0) return 0;
	uint64_t n_len = n / 64;
	uint64_t n_bit = n % 64;
	if (n_bit == 0)
	{
		return vec64(a.num_.begin(), a.num_.begin() + n_len);
	}
	if (a.num_.size() <= n_len)
	{
		return a;
	}
	n_len += 1;
	vec64 r(a.num_.begin(), a.num_.begin() + n_len);
	r.back() &= 0xFFFFFFFFFFFFFFFF >> (64 - n_bit);
	return r;
};
NSROOT::BigUInt NSROOT::power_remainder(const BigUInt& a, const BigUInt& n, const BigUInt& m)
{
	BigUInt result = vec64{ 1 };
	BigUInt a_ = a % m;
	for (uint64_t n_ : n.num_)
	{
		for (uint64_t i = 0; i < 64; ++i)
		{
			if (n_ & 1) result = (result * a_) % m;
			a_ = (a_ * a_) % m;
			n_ >>= 1;
		}
	}
	return result;
};
std::tuple<NSROOT::vec64, std::pair<char, NSROOT::vec64>, std::pair<char, NSROOT::vec64>> NSROOT::v_exgcd(const vec64& a, const vec64& b)
{
	auto mul = [](const std::pair<char, vec64>& a, const vec64& b)->std::pair<char, vec64>
		{
			return { b == vec64{ 0 } ? 0 : a.first, BigUInt::v_multiply(a.second, b) };
		};
	auto sub = [](const std::pair<char, vec64>& a, const std::pair<char, vec64>& b) -> std::pair<char, vec64>
		{
			char a_s = a.first, b_s = b.first;
			b_s *= -1;
			if (a_s == b_s)
			{
				return { a_s, BigUInt::v_add(a.second, b.second) };
			}
			else
			{
				auto abs_compare_res = BigUInt::v_compare(a.second, b.second);
				if (abs_compare_res == std::strong_ordering::equal && a_s != b_s)
				{
					return { 0,{ 0 } };
				}
				char target_sign = abs_compare_res == std::strong_ordering::greater ? a_s : b_s;
				return { target_sign,
					abs_compare_res == std::strong_ordering::greater ?
					BigUInt::v_subtract(a.second, b.second) :
					BigUInt::v_subtract(b.second, a.second),
				};
			}
		};
	vec64 r = b, o_r = a;
	std::pair<char, vec64> s = { 1,{ 1 } }, o_s = { 0,{ 0 } }, t_s;
	std::pair<char, vec64> t = { 0,{ 0 } }, o_t = { 1,{ 1 } }, t_t;
	while (BigUInt::v_compare(r, { 0 }) != std::strong_ordering::equal)
	{
		auto q_r = BigUInt::v_divide(o_r, r);
		o_r = r;
		r = q_r.second;

		t_s = s;
		s = sub(o_s, mul(s, q_r.first));
		o_s = t_s;

		t_t = t;
		t = sub(o_t, mul(t, q_r.first));
		o_t = t_t;
	}
	return { o_r, o_t, o_s };
}
std::tuple<NSROOT::BigUInt, std::pair<char, NSROOT::BigUInt>, std::pair<char, NSROOT::BigUInt>> NSROOT::exgcd(const BigUInt& a, const BigUInt& b)
{
	auto mul = [](const std::pair<char, BigUInt>& a, const BigUInt& b)->std::pair<char, BigUInt>
		{
			return { b == vec64{0} ? 0 : a.first, a.second * b };
		};
	auto sub = [](const std::pair<char, BigUInt>& a, const std::pair<char, BigUInt>& b) -> std::pair<char, BigUInt>
		{
			char a_s = a.first, b_s = b.first;
			b_s *= -1;
			if (a_s == b_s)
			{
				return { a_s, (a.second + b.second) };
			}
			else
			{
				auto abs_compare_res = BigUInt::v_compare(a.second.num_, b.second.num_);
				if (abs_compare_res == std::strong_ordering::equal && a_s != b_s)
				{
					return { 0,0 };
				}
				char target_sign = abs_compare_res == std::strong_ordering::greater ? a_s : b_s;
				return { target_sign,
					abs_compare_res == std::strong_ordering::greater ?
					(a.second - b.second) :
					(b.second - a.second),
				};
			}
		};
	BigUInt r = b, o_r = a;
	std::pair<char, BigUInt> s = { 1, 1 }, o_s = { 0, 0 }, t_s;
	std::pair<char, BigUInt> t = { 0, 0 }, o_t = { 1, 1 }, t_t;
	while (BigUInt::v_compare(r.num_, { 0 }) != std::strong_ordering::equal)
	{
		auto q_r = BigUInt::v_divide(o_r.num_, r.num_);
		o_r = r;
		r = q_r.second;

		t_s = s;
		s = sub(o_s, mul(s, q_r.first));
		o_s = t_s;

		t_t = t;
		t = sub(o_t, mul(t, q_r.first));
		o_t = t_t;
	}
	return { o_r, o_t, o_s };
}
NSROOT::BigUInt NSROOT::exgcd_inverse(const BigUInt& a, const BigUInt& m)
{
	auto [gcd, x, y] = exgcd(a, m);
	if (BigUInt::v_compare(gcd.num_, { 1 }) != std::strong_ordering::equal)
	{
		return 0;
	}
	if (x.first == 1)
	{
		return BigUInt(x.second);
	}
	return BigUInt(BigUInt::v_subtract(m.num_, x.second.num_));
}
std::pair<BigUInt, BigUInt> NSROOT::exgcd_inverses(const BigUInt& a, const BigUInt& m)
{
	auto [gcd, x, y] = v_exgcd(a.num_, m.num_);
	auto fix = [](const std::pair<char, vec64>& a, const BigUInt& m)->BigUInt
		{
			return BigUInt(a.first == 1 ? a.second : BigUInt::v_subtract(m.num_, a.second));
		};
	if (BigUInt::v_compare(gcd, { 1 }) != std::strong_ordering::equal)
	{
		return { vec64{ 0 },vec64{ 0 } };
	}
	return { fix(x,m),fix(y,a) };
}
std::tuple<uint64_t, BigUInt> NSROOT::montgomery_2_power(const BigUInt& n)
{
	uint64_t n_bits = BigUInt::bits_len(n.num_, 1);
	BigUInt r = BigUInt::v_get_2_power(n_bits);
	auto [r_1, n_1] = NSROOT::exgcd_inverses(r, n);
	if (BigUInt::is_zero(n_1)) throw std::invalid_argument("inverse not found");
	BigUInt n_ = r - n_1;
	return { n_bits, n_ };
}
BigUInt NSROOT::montgomery_reducing(const BigUInt& a, const BigUInt& n, uint64_t n_bits, const BigUInt& n_)
{
	BigUInt m = v_remainder_2_power(
		(
			BigUInt::v_multiply(v_remainder_2_power(a.num_, n_bits), n_.num_)
			),
		n_bits
	);
	BigUInt t = (a + m * n) >> n_bits;
	if (t >= n) t = t - n;
	return t;
}
BigUInt NSROOT::montgomery_multiply_remainder(const BigUInt& a, const BigUInt& b, const BigUInt& n)
{
	using BigUint = dog_torch::math::number::BigUnsignedInteger;

	auto [n_bits, n_] = montgomery_2_power(n);
	BigUint a_ = (a << n_bits) % n;
	BigUint b_ = (b << n_bits) % n;
	a_ = montgomery_reducing(a_ * b_, n, n_bits, n_);
	return montgomery_reducing(a_, n, n_bits, n_);
}
BigUInt NSROOT::power_remainder_2_power(const BigUInt& a, const BigUInt& n, uint64_t m)
{
	using BigUint = dog_torch::math::number::BigUnsignedInteger;
	BigUint result = { 1 };
	BigUint a_ = v_remainder_2_power(a.num_, m);
	for (uint64_t n_ : n.num_)
	{
		for (uint64_t i = 0; i < 64; ++i)
		{
			if (n_ & 1) result = remainder_2_power((result * a_), m);
			a_ = remainder_2_power((a_ * a_), m);
			n_ >>= 1;
		}
	}
	return result;
}
BigUInt NSROOT::montgomery_multiply_remainder_with_inv(const BigUInt& a, const BigUInt& b, const BigUInt& n, uint64_t n_bits, const BigUInt& n_)
{
	using BigUint = dog_torch::math::number::BigUnsignedInteger;
	BigUint a_ = (a << n_bits) % n;
	BigUint b_ = (b << n_bits) % n;
	a_ = montgomery_reducing(a_ * b_, n, n_bits, n_);
	return montgomery_reducing(a_, n, n_bits, n_);
}
BigUInt NSROOT::power_remainder_odd_montgomery(const BigUInt& a, const BigUInt& n, const BigUInt& m)
{
	uint64_t m_bits = BigUInt::bits_len(m.num_, 1);
	BigUInt r = BigUInt::v_get_2_power(m_bits);
	auto [r_1, m_1] = NSROOT::exgcd_inverses(r, m);
	BigUInt m_ = r - m_1;

	BigUInt result = r % m;
	BigUInt a_ = (a << m_bits) % m;
	for (uint64_t n_ : n.num_)
	{
		for (uint64_t i = 0; i < 64; ++i)
		{
			if (n_ & 1) result = montgomery_reducing(result * a_, m, m_bits, m_);
			a_ = montgomery_reducing(a_ * a_, m, m_bits, m_);
			n_ >>= 1;
		}
	}
	return montgomery_reducing(result, m, m_bits, m_);
}
BigUInt NSROOT::power_remainder_montgomery(const BigUInt& a, const BigUInt& n, const BigUInt& m)
{
	using BigUint = dog_torch::math::number::BigUnsignedInteger;
	if (!BigUint::is_even(m))
	{
		return power_remainder_odd_montgomery(a, n, m);
	}

	uint64_t low_2 = 0;
	for (; BigUint::bit_at(m.num_, low_2) == 0 && low_2 < BigUint::bits_len(m.num_, 1); ++low_2);
	BigUint pow_2 = { BigUint::v_get_2_power(low_2) };

	BigUint t = m >> low_2;
	BigUint r0 = power_remainder_2_power(a, n, low_2);
	BigUint r1 = power_remainder_odd_montgomery(a, n, t);

	BigUint pow_2_inv = exgcd_inverse(pow_2, t);
	BigUint r = (r0 + (r1 * pow_2_inv) * t) >> low_2;
	return r;
}

const std::vector<bool>& NSROOT::get_small_prime_bitmap()
{
	constexpr uint64_t MAX_PRIME = 1000005;
	constexpr uint64_t MAX_PRIME_SQUARE_ROOT = 1000;
	static std::vector<bool> bitmap;
	if (bitmap.empty())
	{
		bitmap.resize((MAX_PRIME - 3) / 2, true);
		for (uint64_t i = 0; i < bitmap.size(); ++i)
		{
			uint64_t real = i * 2 + 3;
			if (real > MAX_PRIME_SQUARE_ROOT) break;
			if (bitmap[i])
			{
				for (uint64_t no_prime_real = real * 3; no_prime_real < MAX_PRIME; no_prime_real += 2 * real)
				{
					bitmap[(no_prime_real - 3) / 2] = false;
				}
			}
		}
	}
	return bitmap;
};
bool NSROOT::is_possible_prime(const BigUInt& n, uint64_t start_prime_index, uint64_t extra_test)
{
	if (n < 2) return false;
	if (n.num_.front() % 2 == 0) return false;
	const auto& bitmap = get_small_prime_bitmap();
	for (uint64_t i = start_prime_index; i < bitmap.size(); ++i)
	{
		if (!bitmap[i]) continue;
		uint64_t real = i * 2 + 3;
		if ((n % real) == BigUInt(vec64{ 0 })) return false;
	}
	if (extra_test != 0)
	{
		if (((n - 1) % extra_test) == BigUInt(vec64{ 0 })) return false;
	}
	std::vector<BigUInt> a;
	if (n < IntegerNS::get_2_power(64))
	{
		a = { 2, 325, 9375, 28178, 450775, 9780504, 1795265022 };
	}
	else
	{
		for (uint64_t i = 0; i < 64; ++i)
		{
			a.push_back({ IntegerNS::random_num({2},(n - 2).num_) });
		}
	}
	uint64_t s = 0;
	BigUInt d = n - 1;
	while (d.num_.front() % 2 == 0)
	{
		s++;
		d >>= 1;
	}

	for (uint64_t i = 0; i < a.size(); ++i)
	{
		//std::cout << i << std::endl;
		//BigUInt x = power_remainder_montgomery(a[i], d, n);
		BigUInt x = power_remainder(a[i], d, n);
		if (x != 1 && x != n - 1)
		{
			for (uint64_t r = 0; r < s - 1 && x != n - 1; ++r)
			{
				x = x * x % n;
				if (x == 1)
				{
					return false;
				}
			}
			if (x != n - 1)
			{
				return false;
			}
		}
	}
	return true;
};
NSROOT::BigUInt NSROOT::generate_prime(uint64_t byte_length, uint64_t extra_test)
{
	BigUInt big_pi = 6;
	// Candidates are q = big_pi * k + offset. is_possible_prime() rejects any
	// candidate with extra_test | (q - 1), so the offset must be chosen such
	// that (q - 1) is not divisible by extra_test for every k.
	// offset = 1 -> q - 1 = 6k (always divisible by 3). If extra_test divides
	// big_pi (e.g. e = 3), that progression can never yield a usable prime and
	// this loop would spin forever, so fall back to offset = 5 (q - 1 = 6k + 4).
	uint64_t offset = (extra_test > 1 && (6 % extra_test) == 0) ? 5 : 1;
	BigUInt max = BigUInt{ IntegerNS::get_power_2_minus_1(byte_length * 8) };
	BigUInt max_r = max / big_pi;
	BigUInt min = BigUInt{ IntegerNS::get_power_2_minus_1(byte_length * 8 - 1) };
	BigUInt min_r = min / big_pi;
	BigUInt q = BigUInt{ IntegerNS::random_num(min_r.num_, max_r.num_) } * big_pi + BigUInt{ std::vector<uint64_t>{offset} };
	uint64_t i = 0;
	uint64_t test_times = 0;
	while (!is_possible_prime(q, 1, extra_test))
	{
		q += big_pi;
		if (q > max || test_times > 100)
		{
			q = BigUInt{ IntegerNS::random_num(min_r.num_, max_r.num_) } * big_pi + BigUInt{ std::vector<uint64_t>{offset} };
			test_times = 0;
		}
	}
	return q;
}