package kots.oauth2.store.sql

import cats.effect.IO
import cats.effect.Resource
import kots.oauth2.core.Clock
import kots.oauth2.store.ClientErasure
import kots.oauth2.store.ClientErasureContract
import kots.oauth2.store.ClientErasureContract.Stores

abstract class SqlClientErasureSpec(backend: Backend, atomic: Boolean) extends ClientErasureContract {

  protected val erasesRedeemed: Boolean = true

  protected def stores(clock: Clock[IO]): Resource[IO, Stores] =
    backend.database.evalMap { database =>
      for {
        clients <- SqlClientStore.create[IO](database).toOption.get
        grants <- SqlGrantStore.create[IO](database).toOption.get
        tokens <- SqlTokenStore.create[IO](database, clock).toOption.get
        codes <- SqlCodeStore.create[IO](database, clock).toOption.get
        devices <- SqlDeviceStore.create[IO](database, clock).toOption.get
        consents <- SqlConsentStore.create[IO](database).toOption.get
        erasure <- SqlClientErasure.create[IO](database).toOption.get
      } yield Stores(
        clients,
        grants,
        tokens,
        codes,
        devices,
        consents,
        if (atomic) erasure
        else ClientErasure.sequenced(clients, grants, tokens, codes, devices, consents)
      )
    }
}

class EmbeddedClientErasureSpec extends SqlClientErasureSpec(Backend.embedded, atomic = true)

class EmbeddedSequencedClientErasureSpec extends SqlClientErasureSpec(Backend.embedded, atomic = false)

class PostgresClientErasureSpec extends SqlClientErasureSpec(Backend.postgres, atomic = true)
