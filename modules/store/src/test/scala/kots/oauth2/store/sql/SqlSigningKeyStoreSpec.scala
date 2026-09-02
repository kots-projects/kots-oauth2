package kots.oauth2.store.sql

import cats.effect.IO
import cats.effect.Resource
import kots.oauth2.core.Clock
import kots.oauth2.store.SigningKeyStore
import kots.oauth2.store.SigningKeyStoreContract

abstract class SqlSigningKeyStoreSpec(backend: Backend) extends SigningKeyStoreContract {

  protected def stores(clock: Clock[IO]): Resource[IO, SigningKeyStore[IO]] =
    backend.database.evalMap(database => SqlSigningKeyStore.create[IO](database, clock).toOption.get)
}

class EmbeddedSigningKeyStoreSpec extends SqlSigningKeyStoreSpec(Backend.embedded)

class PostgresSigningKeyStoreSpec extends SqlSigningKeyStoreSpec(Backend.postgres)
