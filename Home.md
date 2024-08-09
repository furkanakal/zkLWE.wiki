# Understanding LWE and Homomorphic Ciphertext Addition through Rust Code

## Introduction to Learning With Errors (LWE)

**Learning With Errors (LWE)** is a fundamental problem in cryptography that forms the basis of many modern cryptographic schemes, including fully homomorphic encryption (FHE). The basic idea behind LWE is that given a vector of secret values, adding a small amount of noise (error) to a linear combination of these values makes it computationally infeasible for an attacker to recover the original secret values, even if they know the linear combination.

In the context of encryption, LWE allows the creation of ciphertexts that hide plaintexts by embedding them into noisy linear combinations. The security of LWE relies on the difficulty of solving the problem of distinguishing these noisy combinations from random noise.

## Homomorphic Ciphertext Addition

Homomorphic encryption schemes allow specific operations to be performed on ciphertexts without decrypting them. In this case, **homomorphic ciphertext addition** is the process of adding two ciphertexts together to obtain a new ciphertext. This new ciphertext, when decrypted, reveals the sum of the plaintexts encrypted by the original ciphertexts.

## Code Breakdown

The code provided implements a basic example of LWE ciphertext addition using the Rust programming language and the Plonky2 library, a framework for constructing zero-knowledge proofs.

Let's break down the code into relevant sections and explain each part in detail.

**1. Importing Libraries**

```rust
use anyhow::Result;
use plonky2::field::types::Field;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::CircuitConfig;
use plonky2::plonk::config::{GenericConfig, PoseidonGoldilocksConfig};
use rand::random;
```

This section imports the necessary libraries and modules:
- `anyhow::Result`: A general-purpose result type for error handling.
- `plonky2` modules: These are used to construct and manage circuits, fields, and witnesses.
- `rand::random`: Generates random values.

**2. Main Function and Type Definitions**

```rust
fn main() -> Result<()> {
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;
    type F = <C as GenericConfig<D>>::F;
```

Here, the `main` function is defined. The constant `D` represents the dimensionality of the field, and `C` is the configuration type using PoseidonGoldilocks, a cryptographic hash function. `F` represents the field type used in this configuration.

**3. Generating Random Values**

```rust
    let secret_key: [F; 3] = [F::from_canonical_u64(random::<u64>()), F::from_canonical_u64(random::<u64>()), F::from_canonical_u64(random::<u64>())];
    let a1: [F; 3] = [F::from_canonical_u64(random::<u64>()), F::from_canonical_u64(random::<u64>()), F::from_canonical_u64(random::<u64>())];
    let a2: [F; 3] = [F::from_canonical_u64(random::<u64>()), F::from_canonical_u64(random::<u64>()), F::from_canonical_u64(random::<u64>())];
```

Here, the code generates random vectors `secret_key`, `a1`, and `a2`. These vectors will be used to create the LWE ciphertexts. Each element of the vectors is a field element created from a 64-bit unsigned integer.

**4. Defining LWE Parameters**

```rust
    let m1 = F::from_canonical_u64(1); // Encrypt bit 1
    let m2 = F::from_canonical_u64(0); // Encrypt bit 0
    let e1 = F::from_canonical_u64(38);
    let e2 = F::from_canonical_u64(133);

    let q = F::from_canonical_u64(18446744069414584320);
    let q_half = q / F::TWO;
```

In this section, the plaintexts `m1` and `m2` are defined as bits 1 and 0, respectively. The errors `e1` and `e2` are arbitrary noise values added to the ciphertexts. The modulus `q` is a large prime-like number used to ensure the values stay within a finite field. `q_half` is half of this modulus, which will be used in the encryption process.

**5. Creating LWE Ciphertexts**

```rust
    let b1 = inner_product(&a1, &secret_key) + e1 + m1 * q_half;
    let b2 = inner_product(&a2, &secret_key) + e2 + m2 * q_half;
```

The code calculates the LWE ciphertexts `b1` and `b2`. These are formed by taking the inner product of the random vectors `a1` and `a2` with the secret key, adding the noise (`e1` and `e2`), and finally embedding the plaintexts scaled by `q_half`.

**6. Homomorphic Ciphertext Addition**

```rust
    let a3: Vec<F> = a1.iter().zip(a2.iter()).map(|(&a1i, &a2i)| a1i + a2i).collect();
    let b3 = b1 + b2;
```

This section performs homomorphic addition of the ciphertexts. The vectors `a1` and `a2` are added element-wise to form `a3`, and the scalars `b1` and `b2` are added to form `b3`. The resulting ciphertext `(a3, b3)` represents the sum of the plaintexts `m1` and `m2`.

**7. Circuit Building**

```rust
    let config = CircuitConfig::standard_recursion_config();
    let mut builder = CircuitBuilder::<F, D>::new(config);
```

Here, a new zero-knowledge circuit is created using Plonky2's `CircuitBuilder`. The circuit will be used to verify the correctness of the LWE ciphertext addition.

**8. Circuit Setup**

```rust
    let initial_a1 = builder.add_virtual_target_arr::<3>();
    let initial_a2 = builder.add_virtual_target_arr::<3>();
    let initial_b1 = builder.add_virtual_target();
    let initial_b2 = builder.add_virtual_target();
    let secret_key_target = builder.add_virtual_target_arr::<3>();
    let error1 = builder.add_virtual_target();
    let error2 = builder.add_virtual_target();
    let plaintext1 = builder.add_virtual_target();
    let plaintext2 = builder.add_virtual_target();
    let q_half_target = builder.constant(q_half);
```

The circuit setup involves defining various "targets" or variables that will hold the values to be verified. These include the initial ciphertexts, secret key, errors, plaintexts, and the constant `q_half`.

**9. Calculating and Verifying LWE Ciphertexts within the Circuit**

```rust
    let mut sum_a = builder.constant(F::ZERO);
    for i in 0..3 {
        let term = builder.mul(secret_key_target[i], initial_a1[i]);
        sum_a = builder.add(sum_a, term);
    }
    let plaintext1_scaled = builder.mul(plaintext1, q_half_target);
    let b1_calc = builder.add_many(&[sum_a, error1, plaintext1_scaled]);
```

This part of the code calculates the expected LWE ciphertext `b1` within the circuit using the targets. The process is repeated for `b2`, and then for the final sum `(a3, b3)`.

**10. Circuit Connections and Public Inputs**

```rust
    builder.connect(final_b, b3_calc);
    builder.connect(initial_b1, b1_calc);
    builder.connect(initial_b2, b2_calc);

    for i in 0..3 {
        builder.register_public_input(initial_a1[i]);
        builder.register_public_input(initial_a2[i]);
        builder.register_public_input(final_a[i]);
    }
    builder.register_public_input(initial_b1);
    builder.register_public_input(initial_b2);
    builder.register_public_input(final_b);
    builder.register_public_input(b3_calc);
```

The circuit connects the calculated values with the expected results and registers public inputs to be used in the verification process.

**11. Providing Initial Values**

```rust
    let mut pw = PartialWitness::new();
    for i in 0..3 {
        pw.set_target(initial_a1[i], a1[i]);
        pw.set_target(initial_a2[i], a2[i]);
        pw.set_target(secret_key_target[i], secret_key[i]);
    }
    pw.set_target(initial_b1, b1);
    pw.set_target(initial_b2, b2);
    pw.set_target(error1, e1);
    pw.set_target(error2, e2);
    pw.set_target(plaintext1, m1);
    pw.set_target(plaintext2, m2);
```

The `PartialWitness` object is populated with the initial values, such as the vectors `a1`, `a2`, the secret key, and the errors. These are used to generate a proof.

**12. Building and Verifying the Proof**

```rust
    let data = builder.build::<C>();
    let proof = data.prove(pw)?;

    println!("Final LWE ciphertext sum (a3, b3

) is: ({:?}, {})", a3, b3);

    data.verify(proof)?;

    Ok(())
}
```

Finally, the circuit is built, a proof is generated, and the proof is verified. The sum of the LWE ciphertexts `(a3, b3)` is printed to the console.

**13. Inner Product Function**

```rust
fn inner_product<F: Field>(a: &[F], b: &[F]) -> F {
    a.iter().zip(b.iter()).map(|(&ai, &bi)| ai * bi).sum()
}
```

This helper function computes the inner product of two vectors, which is used in the LWE ciphertext creation.

### 5. Conclusion

The code provided demonstrates the use of LWE and homomorphic addition in a zero-knowledge circuit using Plonky2. By carefully constructing the circuit and verifying the operations within it, this code ensures that the operations on encrypted data are performed correctly without revealing the underlying data.