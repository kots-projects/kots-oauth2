package kots.oauth2.store.memory

import cats.effect.IO
import cats.effect.Resource
import kots.oauth2.core.Clock
import kots.oauth2.store.ClientErasure
import kots.oauth2.store.ClientErasureContract
import kots.oauth2.store.ClientErasureContract.Stores

class MemoryClientErasureSpec extends ClientErasureContract {

  protected val erasesRedeemed: Boolean = false

  protected def stores(clock: Clock[IO]): Resource[IO, Stores] =
    Resource.eval(
      for {
        clients <- InMemoryClientStore.create[IO](Nil)
        grants <- InMemoryGrantStore.create[IO]
        tokens <- InMemoryTokenStore.create[IO](clock)
        codes <- InMemoryCodeStore.create[IO](clock)
        devices <- InMemoryDeviceStore.create[IO](clock)
        consents <- InMemoryConsentStore.create[IO]
      } yield Stores(
        clients,
        grants,
        tokens,
        codes,
        devices,
        consents,
        ClientErasure.sequenced(clients, grants, tokens, codes, devices, consents)
      )
    )
}
