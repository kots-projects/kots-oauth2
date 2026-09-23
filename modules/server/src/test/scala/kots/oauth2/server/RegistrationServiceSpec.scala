package kots.oauth2.server

import java.time.Instant

import cats.effect.IO
import kots.oauth2.core.AccessToken
import kots.oauth2.core.AccessTokenHash
import kots.oauth2.core.AuthorizationDetails
import kots.oauth2.core.Clock
import kots.oauth2.core.GrantId
import kots.oauth2.core.ClientAuthMethod
import kots.oauth2.core.ClientRegistration
import kots.oauth2.core.ClientSecretHash
import kots.oauth2.core.Entropy
import kots.oauth2.core.GrantType
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.RedirectUri
import kots.oauth2.core.Scopes
import kots.oauth2.store.ClientErasure
import kots.oauth2.store.Grant
import kots.oauth2.store.TokenRecord
import kots.oauth2.store.memory.InMemoryClientStore
import kots.oauth2.store.memory.InMemoryCodeStore
import kots.oauth2.store.memory.InMemoryConsentStore
import kots.oauth2.store.memory.InMemoryDeviceStore
import kots.oauth2.store.memory.InMemoryGrantStore
import kots.oauth2.store.memory.InMemoryTokenStore
import munit.CatsEffectSuite

class RegistrationServiceSpec extends CatsEffectSuite {

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(_ => sys.error("fixture"), identity)

  private val callback: RedirectUri = unsafe(RedirectUri.from("https://client.example/cb"))

  private def registration(method: ClientAuthMethod): ClientRegistration =
    ClientRegistration(Set(callback), method, unsafe(Scopes.parse("read")))

  private def setup: IO[(RegistrationService[IO], InMemoryClientStore[IO])] =
    bounded(RegistrationPolicy.unbounded)

  private def bounded(policy: RegistrationPolicy): IO[(RegistrationService[IO], InMemoryClientStore[IO])] = {
    var calls: Int = 0
    val entropy = new Entropy[IO] {
      def bytes(n: Int): IO[Array[Byte]] = IO {
        calls += 1
        Array.fill(n)(calls.toByte)
      }
    }
    stack(entropy, policy).map { case (service, clients, _, _) => (service, clients) }
  }

  private def stack(
      entropy: Entropy[IO],
      policy: RegistrationPolicy
  ): IO[
    (RegistrationService[IO], InMemoryClientStore[IO], InMemoryGrantStore[IO], InMemoryTokenStore[IO])
  ] = {
    val clock = new Clock[IO] {
      def instant: IO[Instant] = IO.pure(Instant.parse("2025-01-01T00:00:00Z"))
    }
    for {
      clients <- InMemoryClientStore.create[IO](List.empty)
      grants <- InMemoryGrantStore.create[IO]
      tokens <- InMemoryTokenStore.create[IO](clock)
      codes <- InMemoryCodeStore.create[IO](clock)
      devices <- InMemoryDeviceStore.create[IO](clock)
      consents <- InMemoryConsentStore.create[IO]
      erasure = ClientErasure.sequenced(clients, grants, tokens, codes, devices, consents)
    } yield (new RegistrationService[IO](clients, entropy, policy, erasure), clients, grants, tokens)
  }

  private val ceiling: RegistrationPolicy = RegistrationPolicy(
    scopes = Some(unsafe(Scopes.parse("read"))),
    redirectSchemes = Some(Set("https")),
    grantTypes = Some(Set(kots.oauth2.core.GrantType.AuthorizationCode))
  )

  test("a registration beyond the scope ceiling is refused on register and on update") {
    val wide =
      registration(ClientAuthMethod.ClientSecretBasic).copy(scopes = unsafe(Scopes.parse("read admin")))
    for {
      pair <- bounded(ceiling)
      (service, clients) = pair
      minted <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      refused <- service.register(wide)
      response = minted.toOption.get
      widened <- service.update(response.clientId.value, response.registrationToken.map(_.value), wide)
      stored <- clients.find(response.clientId)
    } yield {
      assertEquals(refused.left.toOption.map(_.code), Some("invalid_client_metadata"))
      assertEquals(widened.left.toOption.map(_.code), Some("invalid_client_metadata"))
      assertEquals(stored.map(_.scopes), Some(unsafe(Scopes.parse("read"))))
    }
  }

  test("a registration with a redirect scheme or a grant beyond the policy is refused") {
    val custom = registration(ClientAuthMethod.ClientSecretBasic)
      .copy(redirectUris = Set(unsafe(RedirectUri.from("com.example.app:/cb"))))
    val granting = registration(ClientAuthMethod.ClientSecretBasic)
      .copy(grantTypes = Set(kots.oauth2.core.GrantType.ClientCredentials))
    for {
      pair <- bounded(ceiling)
      (service, _) = pair
      scheme <- service.register(custom)
      grant <- service.register(granting)
    } yield {
      assertEquals(scheme.left.toOption.map(_.code), Some("invalid_redirect_uri"))
      assertEquals(grant.left.toOption.map(_.code), Some("invalid_client_metadata"))
    }
  }

  test("an initial token is demanded when the policy holds one") {
    val initial = unsafe(kots.oauth2.core.RegistrationToken.from("initial-1"))
    val guarded = RegistrationPolicy(initialToken = Some(kots.oauth2.core.RegistrationTokenHash.of(initial)))
    for {
      pair <- bounded(guarded)
      (service, _) = pair
      bare <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      wrong <- service.register(registration(ClientAuthMethod.ClientSecretBasic), Some("initial-2"))
      right <- service.register(registration(ClientAuthMethod.ClientSecretBasic), Some("initial-1"))
    } yield {
      assertEquals(bare.left.toOption.map(_.code), Some("invalid_client"))
      assertEquals(wrong.left.toOption.map(_.code), Some("invalid_client"))
      assert(right.isRight)
    }
  }

  test("a confidential registration mints a client with a hashed secret") {
    for {
      pair <- setup
      (service, clients) = pair
      answered <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      response = answered.toOption.get
      stored <- clients.find(response.clientId)
    } yield {
      assert(response.secret.isDefined)
      assertEquals(stored.map(_.authMethod), Some(ClientAuthMethod.ClientSecretBasic))
      assertEquals(stored.map(_.redirectUris), Some(Set(callback)))
      assertEquals(stored.map(_.scopes), Some(unsafe(Scopes.parse("read"))))
      assertEquals(
        stored.flatMap(_.secretHash).map(hash => ClientSecretHash.verify(hash, response.secret.get)),
        Some(true)
      )
    }
  }

  test("a client secret jwt registration keeps the secret for mac verification") {
    for {
      pair <- setup
      (service, clients) = pair
      basic <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      maced <- service.register(registration(ClientAuthMethod.ClientSecretJwt))
      hashedOnly <- clients.find(basic.toOption.get.clientId)
      kept <- clients.find(maced.toOption.get.clientId)
    } yield {
      assertEquals(hashedOnly.flatMap(_.secret), None)
      assertEquals(kept.flatMap(_.secret), maced.toOption.get.secret)
      assert(kept.flatMap(_.secret).isDefined)
    }
  }

  test("an update from basic to jwt mints a plaintext secret that matches the stored hash") {
    for {
      pair <- setup
      (service, clients) = pair
      minted <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      response = minted.toOption.get
      token = response.registrationToken.get.value
      before <- clients.find(response.clientId)
      updated <- service.update(
        response.clientId.value,
        Some(token),
        registration(ClientAuthMethod.ClientSecretJwt)
      )
      after <- clients.find(response.clientId)
    } yield {
      val secret = updated.toOption.get.secret
      assert(secret.isDefined)
      assertEquals(after.flatMap(_.secret), secret)
      assertEquals(after.flatMap(_.secretHash), secret.map(ClientSecretHash.of))
      assert(after.flatMap(_.secretHash) != before.flatMap(_.secretHash))
      assertEquals(
        secret.map(value =>
          kots.oauth2.jose.Hs256.verify(kots.oauth2.jose.Hs256.sign(value, "payload"), value)
        ),
        Some(Right("payload"))
      )
    }
  }

  test("an update from jwt to basic clears the plaintext but keeps the hash") {
    for {
      pair <- setup
      (service, clients) = pair
      minted <- service.register(registration(ClientAuthMethod.ClientSecretJwt))
      response = minted.toOption.get
      token = response.registrationToken.get.value
      before <- clients.find(response.clientId)
      updated <- service.update(
        response.clientId.value,
        Some(token),
        registration(ClientAuthMethod.ClientSecretBasic)
      )
      after <- clients.find(response.clientId)
    } yield {
      assert(minted.toOption.get.secret.isDefined)
      assertEquals(updated.toOption.get.secret, None)
      assertEquals(after.flatMap(_.secret), None)
      assertEquals(after.flatMap(_.secretHash), before.flatMap(_.secretHash))
    }
  }

  test("an update to a secretless method clears the hash and the plaintext") {
    for {
      pair <- setup
      (service, clients) = pair
      minted <- service.register(registration(ClientAuthMethod.ClientSecretJwt))
      response = minted.toOption.get
      token = response.registrationToken.get.value
      updated <- service.update(response.clientId.value, Some(token), registration(ClientAuthMethod.None))
      after <- clients.find(response.clientId)
      reread <- service.read(response.clientId.value, Some(token))
    } yield {
      assertEquals(updated.toOption.get.secret, None)
      assertEquals(after.flatMap(_.secret), None)
      assertEquals(after.flatMap(_.secretHash), None)
      assertEquals(reread.toOption.get.secret, None)
    }
  }

  test("a jwt update returns the secret already held, and a read never does") {
    for {
      pair <- setup
      (service, clients) = pair
      minted <- service.register(registration(ClientAuthMethod.ClientSecretJwt))
      response = minted.toOption.get
      token = response.registrationToken.get.value
      before <- clients.find(response.clientId)
      read <- service.read(response.clientId.value, Some(token))
      updated <- service.update(
        response.clientId.value,
        Some(token),
        registration(ClientAuthMethod.ClientSecretJwt).copy(scopes = unsafe(Scopes.parse("read write")))
      )
      after <- clients.find(response.clientId)
    } yield {
      assertEquals(read.toOption.get.secret, None)
      assertEquals(updated.toOption.get.secret, minted.toOption.get.secret)
      assertEquals(after.flatMap(_.secret), minted.toOption.get.secret)
      assertEquals(after.flatMap(_.secretHash), before.flatMap(_.secretHash))
    }
  }

  test("a mutual tls registration mints a client without a secret") {
    for {
      pair <- setup
      (service, clients) = pair
      answered <- service.register(registration(ClientAuthMethod.TlsClientAuth))
      selfSigned <- service.register(registration(ClientAuthMethod.SelfSignedTlsClientAuth))
      stored <- clients.find(answered.toOption.get.clientId)
    } yield {
      assertEquals(answered.toOption.get.secret, None)
      assertEquals(selfSigned.toOption.get.secret, None)
      assertEquals(stored.flatMap(_.secretHash), None)
    }
  }

  test("a public registration mints a client without a secret") {
    for {
      pair <- setup
      (service, clients) = pair
      answered <- service.register(registration(ClientAuthMethod.None))
      response = answered.toOption.get
      stored <- clients.find(response.clientId)
    } yield {
      assertEquals(response.secret, None)
      assertEquals(stored.flatMap(_.secretHash), None)
    }
  }

  test("every registration mints a distinct client id") {
    for {
      pair <- setup
      (service, _) = pair
      first <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      second <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
    } yield assert(first.toOption.get.clientId != second.toOption.get.clientId)
  }

  test("a registration token reads, updates and deletes its own registration") {
    for {
      pair <- setup
      (service, clients) = pair
      minted <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      response = minted.toOption.get
      token = response.registrationToken.get
      read <- service.read(response.clientId.value, Some(token.value))
      updated <- service.update(
        response.clientId.value,
        Some(token.value),
        registration(ClientAuthMethod.ClientSecretBasic).copy(scopes = unsafe(Scopes.parse("read write")))
      )
      removed <- service.remove(response.clientId.value, Some(token.value))
      afterwards <- service.read(response.clientId.value, Some(token.value))
      gone <- clients.find(response.clientId)
    } yield {
      assertEquals(read.toOption.get.registration.scopes, unsafe(Scopes.parse("read")))
      assertEquals(read.toOption.get.secret, None)
      assertEquals(read.toOption.get.registrationToken, None)
      assertEquals(updated.toOption.get.registration.scopes, unsafe(Scopes.parse("read write")))
      assertEquals(removed, Right(()))
      assertEquals(afterwards.left.toOption.map(_.code), Some("invalid_client"))
      assertEquals(gone, None)
    }
  }

  test("removing a client revokes its grants and removes its tokens") {
    val entropy = new Entropy[IO] {
      def bytes(n: Int): IO[Array[Byte]] = IO.pure(Array.fill(n)(7.toByte))
    }
    val access = unsafe(AccessToken.from("at-1"))
    val grantId = unsafe(GrantId.from("grant-1"))
    val subject = unsafe(kots.oauth2.core.Subject.from("user-1"))
    val scopes = unsafe(Scopes.parse("read"))
    for {
      built <- stack(entropy, RegistrationPolicy.unbounded)
      (service, _, grants, tokens) = built
      minted <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      response = minted.toOption.get
      _ <- grants.save(
        Grant(grantId, response.clientId, subject, scopes, AuthorizationDetails.empty, revoked = false)
      )
      now = Instant.parse("2025-01-01T00:00:00Z")
      _ <- tokens.save(
        TokenRecord(
          accessTokenHash = AccessTokenHash.of(access),
          refreshTokenHash = None,
          grantId = grantId,
          clientId = response.clientId,
          subject = subject,
          scopes = scopes,
          details = AuthorizationDetails.empty,
          issuedAt = now,
          accessExpiresAt = now.plusSeconds(3600L),
          refreshExpiresAt = None
        )
      )
      removed <- service.remove(response.clientId.value, response.registrationToken.map(_.value))
      grant <- grants.find(grantId)
      token <- tokens.findByAccess(access)
    } yield {
      assertEquals(removed, Right(()))
      assertEquals(grant.map(_.revoked), Some(true))
      assertEquals(token, None)
    }
  }

  test("a wrong or missing registration token is refused") {
    for {
      pair <- setup
      (service, _) = pair
      minted <- service.register(registration(ClientAuthMethod.ClientSecretBasic))
      response = minted.toOption.get
      wrong <- service.read(response.clientId.value, Some("wrong"))
      missing <- service.read(response.clientId.value, None)
      unknown <- service.read("client-9", response.registrationToken.map(_.value))
    } yield {
      assertEquals(wrong.left.toOption.map(_.code), Some("invalid_client"))
      assertEquals(missing.left.toOption.map(_.code), Some("invalid_client"))
      assertEquals(unknown.left.toOption.map(_.code), Some("invalid_client"))
    }
  }

  test("a registration's grant types are kept with its client, and an update replaces them") {
    val coded = registration(ClientAuthMethod.ClientSecretBasic)
    val machine = coded.copy(grantTypes = Set[GrantType](GrantType.ClientCredentials))
    for {
      pair <- setup
      (service, clients) = pair
      answered <- service.register(coded)
      response = answered.toOption.get
      first <- clients.find(response.clientId)
      updated <- service.update(response.clientId.value, response.registrationToken.map(_.value), machine)
      second <- clients.find(response.clientId)
    } yield {
      assertEquals(first.map(_.grantTypes), Some(Set[GrantType](GrantType.AuthorizationCode)))
      assertEquals(updated.map(_.registration.grantTypes), Right(machine.grantTypes))
      assertEquals(second.map(_.grantTypes), Some(machine.grantTypes))
    }
  }
}
