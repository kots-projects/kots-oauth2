package kots.oauth2.jose

import java.security.KeyPairGenerator
import java.util.Base64

import kots.oauth2.jose.Fakes.unsafe
import munit.FunSuite

class SigningPairSpec extends FunSuite {

  private def generated: java.security.KeyPair = {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair
  }

  test("an rsa pair publishes its modulus without a sign byte") {
    val pair = unsafe(SigningPair.rsa(Fakes.keyId("key-1"), generated))
    val modulus = pair.published.parameters("n")
    val raw = Base64.getUrlDecoder.decode(modulus)
    assertEquals(raw.length, 256)
    assert(raw.head != 0.toByte)
  }

  test("a pair signs tokens that verify against its published key") {
    val pair = unsafe(SigningPair.rsa(Fakes.keyId("key-1"), generated))
    val compact = Jws
      .sign(pair.signing.alg, pair.signing.kid, pair.signing.key, """{"sub":"user-1"}""")
      .toOption
      .get
    assertEquals(Jws.verify(compact, Jwks(List(pair.published))).toOption, Some("""{"sub":"user-1"}"""))
  }

  test("a pair refuses a published key of another identifier") {
    val pair = unsafe(SigningPair.rsa(Fakes.keyId("key-1"), generated))
    assert(SigningPair.of(pair.signing, Fakes.rsa("key-2")).isLeft)
  }

  test("a pair refuses a key that is not rsa") {
    val generator = KeyPairGenerator.getInstance("EC")
    generator.initialize(256)
    assert(SigningPair.rsa(Fakes.keyId("key-1"), generator.generateKeyPair).isLeft)
  }
}
