package kots.oauth2.server

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant

import cats.effect.IO
import cats.effect.kernel.Ref
import kots.oauth2.core.ClientId
import kots.oauth2.core.Clock
import kots.oauth2.core.DeviceCode
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.core.UserCode
import kots.oauth2.store.DeviceRecord
import kots.oauth2.store.memory.InMemoryDeviceStore
import munit.CatsEffectSuite

class DeviceVerificationEndpointSpec extends CatsEffectSuite {

  private val Start: Instant = Instant.parse("2025-01-01T00:00:00Z")

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(_ => sys.error("fixture"), identity)

  private val user: UserCode = unsafe(UserCode.from("BCDF-GHJK"))

  private val session: SessionId = unsafe(SessionId.from("session-1"))

  private val owner: Subject = unsafe(Subject.from("user-1"))

  private val secret: String = "form-secret"

  private val record: DeviceRecord = DeviceRecord(
    deviceCode = unsafe(DeviceCode.from("device-1")),
    userCode = user,
    clientId = unsafe(ClientId.from("client-1")),
    scopes = unsafe(Scopes.parse("read")),
    expiresAt = Start.plusSeconds(7200L),
    subject = None,
    denied = false,
    lastPolledAt = None
  )

  private val login: Login[IO] = new Login[IO] {
    def subject(id: Option[SessionId]): IO[Option[Subject]] = IO.pure(id.map(_ => owner))
  }

  private def setup: IO[(DeviceVerificationEndpoint[IO], Ref[IO, Instant], InMemoryDeviceStore[IO])] =
    for {
      moment <- Ref.of[IO, Instant](Start)
      clock = new Clock[IO] { def instant: IO[Instant] = moment.get }
      devices <- InMemoryDeviceStore.create[IO](clock)
      _ <- devices.save(record)
    } yield (new DeviceVerificationEndpoint[IO](devices, login, secret, clock), moment, devices)

  private def issued(endpoint: DeviceVerificationEndpoint[IO]): IO[String] =
    endpoint
      .decide(Some(session.value), Map("user_code" -> user.value))
      .map(_.toOption.get)
      .map(page => "name=\"request_token\" value=\"([^\"]+)\"".r.findFirstMatchIn(page).get.group(1))

  private def approve(endpoint: DeviceVerificationEndpoint[IO], token: String): IO[String] =
    endpoint
      .decide(
        Some(session.value),
        Map("user_code" -> user.value, "request_token" -> token, "approve" -> "yes")
      )
      .map(_.toOption.get)

  test("a confirmation token approves within its lifetime") {
    for {
      triple <- setup
      (endpoint, _, devices) = triple
      token <- issued(endpoint)
      page <- approve(endpoint, token)
      stored <- devices.poll(record.deviceCode)
    } yield {
      assert(page.contains("approved"), page)
      assertEquals(stored.flatMap(_.subject), Some(owner))
    }
  }

  test("a confirmation token lapses after its lifetime") {
    for {
      triple <- setup
      (endpoint, moment, devices) = triple
      token <- issued(endpoint)
      _ <- moment.set(Start.plus(DeviceVerificationEndpoint.TokenLifetime).plusSeconds(1L))
      page <- approve(endpoint, token)
      stored <- devices.poll(record.deviceCode)
    } yield {
      assertEquals(page, DeviceVerificationEndpoint.forged)
      assertEquals(stored.flatMap(_.subject), None)
    }
  }

  test("a bare digest of the secret and the fields is not a token") {
    val digest = MessageDigest
      .getInstance("SHA-256")
      .digest((secret + " " + session.value + " " + user.value).getBytes(StandardCharsets.UTF_8))
      .map(byte => f"$byte%02x")
      .mkString
    for {
      triple <- setup
      (endpoint, _, _) = triple
      page <- approve(endpoint, digest)
    } yield assertEquals(page, DeviceVerificationEndpoint.forged)
  }

  test("a token of another session is refused") {
    for {
      triple <- setup
      (endpoint, _, _) = triple
      token <- issued(endpoint)
      page <- endpoint
        .decide(
          Some("session-2"),
          Map("user_code" -> user.value, "request_token" -> token, "approve" -> "yes")
        )
        .map(_.toOption.get)
    } yield assertEquals(page, DeviceVerificationEndpoint.forged)
  }
}
