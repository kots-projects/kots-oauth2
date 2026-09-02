package kots.oauth2.store.sql

import java.util.Base64

import cats.effect.IO
import kots.data.Database
import kots.data.Decoder
import kots.data.Fragment
import kots.oauth2.core.ClientAuthMethod
import kots.oauth2.core.ClientId
import kots.oauth2.core.ClientSecret
import kots.oauth2.core.ParseFailure
import kots.oauth2.core.Scopes
import kots.oauth2.store.Client
import kots.secrets.Binding
import kots.secrets.KeyId
import kots.secrets.SealedText
import munit.CatsEffectSuite

abstract class SqlSealedClientSpec(backend: Backend) extends CatsEffectSuite {

  private def unsafe[A](parsed: Either[ParseFailure, A]): A =
    parsed.fold(_ => sys.error("fixture"), identity)

  private def sealer(fill: Byte, name: String): SealedText =
    SealedText
      .of(Base64.getEncoder.encodeToString(Array.fill[Byte](32)(fill)), KeyId.parse(name).toOption.get)
      .toOption
      .get

  private val key1 = sealer(1, "k1")

  private val key2 = sealer(2, "k2")

  private val id: ClientId = unsafe(ClientId.from("client-1"))

  private val other: ClientId = unsafe(ClientId.from("client-2"))

  private def client(clientId: ClientId, secret: String): Client = Client(
    clientId,
    Set.empty,
    unsafe(Scopes.parse("read")),
    ClientAuthMethod.ClientSecretJwt,
    None,
    secret = Some(unsafe(ClientSecret.from(secret)))
  )

  private def column(database: Database[IO], clientId: ClientId): IO[String] =
    database.session
      .use(
        _.query(Fragment.sql(s"SELECT secret FROM clients WHERE client_id = '${clientId.value}'"))(
          Decoder[String]
        )
      )
      .map(_.head)

  private def raw(database: Database[IO], statement: String): IO[Unit] =
    database.session.use(_.execute(Fragment.sql(statement))).void

  private val databases = ResourceFunFixture(backend.database)

  databases.test("the stored secret is sealed, bound to its client and column, and read back") { database =>
    for {
      store <- SqlClientStore.sealedBy[IO](database, key1).toOption.get
      _ <- store.save(client(id, "s3cret-jwt"))
      stored <- column(database, id)
      found <- store.find(id)
    } yield {
      assert(stored.startsWith(SealedText.Marker), stored)
      assert(!stored.contains("s3cret-jwt"), stored)
      assertEquals(key1.open(stored, Binding("client-1", "secret")), Right("s3cret-jwt"))
      assert(key1.open(stored, Binding("client-2", "secret")).isLeft)
      assert(key1.open(stored, Binding("client-1", "secret_hash")).isLeft)
      assertEquals(found.flatMap(_.secret.map(_.value)), Some("s3cret-jwt"))
    }
  }

  databases.test("a long secret is stored whole") { database =>
    val long = "s" * 400
    for {
      store <- SqlClientStore.sealedBy[IO](database, key1).toOption.get
      _ <- store.save(client(id, long))
      found <- store.find(id)
    } yield assertEquals(found.flatMap(_.secret.map(_.value)), Some(long))
  }

  databases.test("a client sealed under another key is refused") { database =>
    for {
      first <- SqlClientStore.sealedBy[IO](database, key1).toOption.get
      _ <- first.save(client(id, "s3cret-jwt"))
      second <- SqlClientStore.sealedBy[IO](database, key2).toOption.get
      refused <- second.find(id).attempt
    } yield {
      assert(refused.isLeft)
      assert(!refused.left.toOption.get.getMessage.contains("s3cret-jwt"))
    }
  }

  databases.test("a sealed secret copied to another client is refused") { database =>
    for {
      store <- SqlClientStore.sealedBy[IO](database, key1).toOption.get
      _ <- store.save(client(id, "s3cret-jwt"))
      _ <- store.save(client(other, "another"))
      stored <- column(database, id)
      _ <- raw(database, s"UPDATE clients SET secret = '$stored' WHERE client_id = 'client-2'")
      refused <- store.find(other).attempt
    } yield assert(refused.isLeft)
  }

  databases.test("a plaintext secret is sealed once when the sealed store opens") { database =>
    for {
      plain <- SqlClientStore.create[IO](database).toOption.get
      _ <- plain.save(client(id, "s3cret-jwt"))
      _ <- plain.save(client(other, "another").copy(secret = None))
      before <- column(database, id)
      store <- SqlClientStore.sealedBy[IO](database, key1).toOption.get
      after <- column(database, id)
      found <- store.find(id)
      absent <- store.find(other)
      _ <- SqlClientStore.sealedBy[IO](database, key1).toOption.get
      same <- column(database, id)
    } yield {
      assertEquals(before, "s3cret-jwt")
      assert(after.startsWith(SealedText.Marker), after)
      assertEquals(key1.open(after, Binding("client-1", "secret")), Right("s3cret-jwt"))
      assertEquals(found.flatMap(_.secret.map(_.value)), Some("s3cret-jwt"))
      assertEquals(absent.flatMap(_.secret), None)
      assertEquals(same, after)
    }
  }
}

class EmbeddedSealedClientSpec extends SqlSealedClientSpec(Backend.embedded)

class PostgresSealedClientSpec extends SqlSealedClientSpec(Backend.postgres)
