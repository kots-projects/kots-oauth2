package kots.oauth2.store

import java.security.KeyPairGenerator
import java.time.Instant

import cats.effect.IO
import cats.effect.Resource
import cats.effect.kernel.Ref
import kots.oauth2.core.Clock
import kots.oauth2.jose.Fakes
import kots.oauth2.jose.Jws
import kots.oauth2.jose.Jwks
import kots.oauth2.jose.SigningPair
import munit.CatsEffectSuite

abstract class SigningKeyStoreContract extends CatsEffectSuite {

  protected def stores(clock: Clock[IO]): Resource[IO, SigningKeyStore[IO]]

  protected val Start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private def pair(kid: String): SigningPair = {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    Fakes.unsafe(SigningPair.rsa(Fakes.keyId(kid), generator.generateKeyPair))
  }

  private lazy val first: SigningPair = pair("key-1")

  private lazy val second: SigningPair = pair("key-2")

  private val fixture = ResourceFunFixture(
    Resource.eval(Ref.of[IO, Instant](Start)).flatMap { moment =>
      stores(new Clock[IO] { def instant: IO[Instant] = moment.get }).map(store => (store, moment))
    }
  )

  private def signed(candidate: SigningPair): String =
    Jws
      .sign(candidate.signing.alg, candidate.signing.kid, candidate.signing.key, """{"sub":"user-1"}""")
      .toOption
      .get

  private def verifies(compact: String, published: Jwks): Boolean = Jws.verify(compact, published).isRight

  fixture.test("an empty store has no current key and publishes none") { case (store, _) =>
    for {
      current <- store.current
      published <- store.jwks
    } yield {
      assertEquals(current, None)
      assertEquals(published, Jwks.empty)
    }
  }

  fixture.test("an added pair is the current key and its public key is published") { case (store, _) =>
    for {
      _ <- store.add(first)
      current <- store.current
      published <- store.jwks
    } yield {
      assertEquals(current.map(_.kid), Some(first.signing.kid))
      assertEquals(current.map(_.key), Some(first.signing.key))
      assertEquals(published.keys, List(first.published))
    }
  }

  fixture.test("a rotation keeps the retired key verifying until its expiry") { case (store, moment) =>
    val until = Start.plusSeconds(600L)
    for {
      _ <- store.add(first)
      retired <- store.rotate(second, until)
      current <- store.current
      before <- store.jwks
      _ <- moment.set(until)
      after <- store.jwks
    } yield {
      assertEquals(retired, Some(first.signing.kid))
      assertEquals(current.map(_.kid), Some(second.signing.kid))
      assertEquals(before.keys.map(_.kid), List(first.published.kid, second.published.kid))
      assert(verifies(signed(first), before))
      assertEquals(after.keys, List(second.published))
      assert(!verifies(signed(first), after))
      assert(verifies(signed(second), after))
    }
  }

  fixture.test("a rotation of an empty store retires nothing") { case (store, _) =>
    for {
      retired <- store.rotate(first, Start.plusSeconds(600L))
      current <- store.current
    } yield {
      assertEquals(retired, None)
      assertEquals(current.map(_.kid), Some(first.signing.kid))
    }
  }

  fixture.test("a retired current key leaves no current key") { case (store, _) =>
    for {
      _ <- store.add(first)
      _ <- store.retire(first.signing.kid, Start.plusSeconds(600L))
      current <- store.current
      published <- store.jwks
    } yield {
      assertEquals(current, None)
      assertEquals(published.keys, List(first.published))
    }
  }

  fixture.test("a sweep removes only the expired retired keys") { case (store, moment) =>
    for {
      _ <- store.add(first)
      _ <- store.rotate(second, Start.plusSeconds(600L))
      early <- store.sweep
      _ <- moment.set(Start.plusSeconds(600L))
      swept <- store.sweep
      current <- store.current
      published <- store.jwks
    } yield {
      assertEquals(early, 0)
      assertEquals(swept, 1)
      assertEquals(current.map(_.kid), Some(second.signing.kid))
      assertEquals(published.keys, List(second.published))
    }
  }

  fixture.test("adding a known identifier replaces the key and makes it current") { case (store, _) =>
    for {
      _ <- store.add(first)
      _ <- store.retire(first.signing.kid, Start.plusSeconds(600L))
      _ <- store.add(first)
      current <- store.current
      published <- store.jwks
    } yield {
      assertEquals(current.map(_.kid), Some(first.signing.kid))
      assertEquals(published.keys.size, 1)
    }
  }
}
