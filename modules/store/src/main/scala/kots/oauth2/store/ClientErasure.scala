package kots.oauth2.store

import cats.Monad
import cats.syntax.flatMap._

import kots.oauth2.core.ClientId

/** Deletes a client with everything issued to it. */
trait ClientErasure[F[_]] {
  def erase(clientId: ClientId): F[Unit]
}

object ClientErasure {

  /** Steps through the stores in turn; not atomic across them, safe to repeat. */
  def sequenced[F[_]: Monad](
      clients: ClientStore[F],
      grants: GrantStore[F],
      tokens: TokenStore[F],
      codes: CodeStore[F],
      devices: DeviceStore[F],
      consents: ConsentStore[F]
  ): ClientErasure[F] = new ClientErasure[F] {
    def erase(clientId: ClientId): F[Unit] =
      grants.revokeClient(clientId) >>
        tokens.removeClient(clientId) >>
        codes.removeClient(clientId) >>
        devices.removeClient(clientId) >>
        consents.removeClient(clientId) >>
        clients.delete(clientId)
  }
}
