package kots.oauth2.store.sql

import java.security.KeyPairGenerator
import java.time.Instant
import java.util.Base64

import cats.effect.IO
import kots.data.Decoder
import kots.data.Fragment
import kots.oauth2.core.Clock
import kots.oauth2.jose.Fakes
import kots.oauth2.jose.SigningPair
import kots.oauth2.store.KeySeal
import munit.CatsEffectSuite

class SqlSigningKeySealSpec extends CatsEffectSuite {

  private val reversing: KeySeal[IO] = new KeySeal[IO] {
    def seal(plain: Array[Byte]): IO[Array[Byte]] = IO.pure(plain.reverse)

    def open(stored: Array[Byte]): IO[Array[Byte]] = IO.pure(stored.reverse)
  }

  private val clock: Clock[IO] = new Clock[IO] {
    def instant: IO[Instant] = IO.pure(Instant.parse("2025-01-01T00:00:00Z"))
  }

  test("a private key is stored sealed and opened when read") {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    val pair = Fakes.unsafe(SigningPair.rsa(Fakes.keyId("key-1"), generator.generateKeyPair))
    Backend.embedded.database.use { database =>
      for {
        store <- SqlSigningKeyStore.sealedBy[IO](database, clock, reversing).toOption.get
        _ <- store.add(pair)
        stored <- database.session.use(
          _.query(Fragment.sql("SELECT private_key FROM signing_keys"))(Decoder[String])
        )
        current <- store.current
      } yield {
        val plain = Base64.getEncoder.encodeToString(pair.signing.key.getEncoded)
        assertEquals(stored.size, 1)
        assertNotEquals(stored.head, plain)
        assertEquals(stored.head, Base64.getEncoder.encodeToString(pair.signing.key.getEncoded.reverse))
        assertEquals(current.map(_.key), Some(pair.signing.key))
      }
    }
  }
}
