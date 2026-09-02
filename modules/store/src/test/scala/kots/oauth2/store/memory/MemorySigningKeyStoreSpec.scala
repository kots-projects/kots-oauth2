package kots.oauth2.store.memory

import cats.effect.IO
import cats.effect.Resource
import kots.oauth2.core.Clock
import kots.oauth2.store.SigningKeyStore
import kots.oauth2.store.SigningKeyStoreContract

class MemorySigningKeyStoreSpec extends SigningKeyStoreContract {

  protected def stores(clock: Clock[IO]): Resource[IO, SigningKeyStore[IO]] =
    Resource.eval(InMemorySigningKeyStore.create[IO](clock))
}
