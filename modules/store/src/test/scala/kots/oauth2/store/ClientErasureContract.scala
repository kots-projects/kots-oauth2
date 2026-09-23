package kots.oauth2.store

import java.time.Instant

import cats.effect.IO
import cats.effect.Resource
import cats.syntax.all._
import kots.oauth2.core.AccessToken
import kots.oauth2.core.AccessTokenHash
import kots.oauth2.core.AuthorizationCode
import kots.oauth2.core.AuthorizationDetails
import kots.oauth2.core.ClientAuthMethod
import kots.oauth2.core.ClientId
import kots.oauth2.core.Clock
import kots.oauth2.core.CodeChallenge
import kots.oauth2.core.CodeChallengeMethod
import kots.oauth2.core.DeviceCode
import kots.oauth2.core.GrantId
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.Pkce
import kots.oauth2.core.RefreshToken
import kots.oauth2.core.RefreshTokenHash
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.core.UserCode
import munit.CatsEffectSuite

object ClientErasureContract {

  final case class Seed(
      client: ClientId,
      grant: GrantId,
      access: AccessToken,
      retired: RefreshToken,
      code: AuthorizationCode,
      device: DeviceCode
  )

  final case class Stores(
      clients: ClientStore[IO],
      grants: GrantStore[IO],
      tokens: TokenStore[IO],
      codes: CodeStore[IO],
      devices: DeviceStore[IO],
      consents: ConsentStore[IO],
      erasure: ClientErasure[IO]
  )
}

abstract class ClientErasureContract extends CatsEffectSuite {

  import ClientErasureContract.Seed
  import ClientErasureContract.Stores

  protected def stores(clock: Clock[IO]): Resource[IO, Stores]

  protected def erasesRedeemed: Boolean

  private val Start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(failure => sys.error(failure.toString), identity)

  private val clock: Clock[IO] = new Clock[IO] {
    def instant: IO[Instant] = IO.pure(Start)
  }

  private val subject: Subject = unsafe(Subject.from("user-1"))

  private val scopes: Scopes = unsafe(Scopes.parse("read"))

  private val doomed: ClientId = unsafe(ClientId.from("client-doomed"))

  private val kept: ClientId = unsafe(ClientId.from("client-kept"))

  private def seedOf(client: ClientId, tag: String): Seed =
    Seed(
      client,
      unsafe(GrantId.from(s"grant-$tag")),
      unsafe(AccessToken.from(s"at-$tag")),
      unsafe(RefreshToken.from(s"rt-old-$tag")),
      unsafe(AuthorizationCode.from(s"code-$tag")),
      unsafe(DeviceCode.from(s"device-$tag"))
    )

  private def token(seed: Seed, access: AccessToken, refresh: RefreshToken): TokenRecord =
    TokenRecord(
      accessTokenHash = AccessTokenHash.of(access),
      refreshTokenHash = Some(RefreshTokenHash.of(refresh)),
      grantId = seed.grant,
      clientId = seed.client,
      subject = subject,
      scopes = scopes,
      details = AuthorizationDetails.empty,
      issuedAt = Start,
      accessExpiresAt = Start.plusSeconds(3600L),
      refreshExpiresAt = Some(Start.plusSeconds(7200L))
    )

  private def plant(stores: Stores, seed: Seed, tag: String): IO[Unit] = {
    val live = unsafe(RefreshToken.from(s"rt-live-$tag"))
    for {
      _ <- stores.clients.save(
        Client(seed.client, Set.empty, scopes, ClientAuthMethod.None, None)
      )
      _ <- stores.grants.save(
        Grant(seed.grant, seed.client, subject, scopes, AuthorizationDetails.empty, revoked = false)
      )
      _ <- stores.tokens.save(token(seed, unsafe(AccessToken.from(s"at-first-$tag")), seed.retired))
      _ <- stores.tokens.retire(seed.retired, seed.grant)
      _ <- stores.tokens.save(token(seed, seed.access, live))
      _ <- stores.codes.save(
        CodeRecord(
          code = seed.code,
          clientId = seed.client,
          redirectUri = unsafe(kots.oauth2.core.RedirectUri.from("https://client.example/cb")),
          redirectSupplied = true,
          subject = subject,
          scopes = scopes,
          details = AuthorizationDetails.empty,
          pkce = Some(
            Pkce(unsafe(CodeChallenge.from("a" * 43)), CodeChallengeMethod.S256)
          ),
          expiresAt = Start.plusSeconds(60L)
        )
      )
      _ <- stores.codes.redeem(unsafe(AuthorizationCode.from(s"redeemed-$tag")), seed.grant)
      _ <- stores.devices.save(
        DeviceRecord(
          deviceCode = seed.device,
          userCode = unsafe(UserCode.from(if (tag == "doomed") "BCDF-GHJK" else "MNPQ-RSTV")),
          clientId = seed.client,
          scopes = scopes,
          expiresAt = Start.plusSeconds(600L),
          subject = None,
          denied = false,
          lastPolledAt = None
        )
      )
      _ <- stores.consents.grant(ConsentRecord(seed.client, subject, scopes))
    } yield ()
  }

  private def survivors(stores: Stores, seed: Seed, tag: String): IO[List[Boolean]] =
    List(
      stores.clients.find(seed.client).map(_.isDefined),
      stores.grants.find(seed.grant).map(_.exists(!_.revoked)),
      stores.tokens.findByAccess(seed.access).map(_.isDefined),
      stores.tokens.rotated(seed.retired).map(_.isDefined),
      stores.codes.consume(seed.code).map(_.isDefined),
      stores.codes.redeemed(unsafe(AuthorizationCode.from(s"redeemed-$tag"))).map(_.isDefined),
      stores.devices.poll(seed.device).map(_.isDefined),
      stores.consents.decide(seed.client, subject, scopes)
    ).sequence

  private val fixture = ResourceFunFixture(stores(clock))

  fixture.test("an erased client leaves no grant, token, code, device or consent live") { stores =>
    val target = seedOf(doomed, "doomed")
    val other = seedOf(kept, "kept")
    for {
      _ <- plant(stores, target, "doomed")
      _ <- plant(stores, other, "kept")
      _ <- stores.erasure.erase(doomed)
      gone <- survivors(stores, target, "doomed")
      grant <- stores.grants.find(target.grant)
      intact <- survivors(stores, other, "kept")
    } yield {
      assertEquals(gone, List(false, false, false, false, false, !erasesRedeemed, false, false))
      assertEquals(grant.map(_.revoked).getOrElse(true), true)
      assertEquals(intact, List.fill(8)(true))
    }
  }

  fixture.test("erasing an unknown client changes nothing") { stores =>
    val other = seedOf(kept, "kept")
    for {
      _ <- plant(stores, other, "kept")
      _ <- stores.erasure.erase(doomed)
      intact <- survivors(stores, other, "kept")
    } yield assertEquals(intact, List.fill(8)(true))
  }
}
