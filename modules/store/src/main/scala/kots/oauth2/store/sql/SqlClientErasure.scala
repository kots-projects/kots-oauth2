package kots.oauth2.store.sql

import cats.effect.kernel.MonadCancelThrow
import cats.syntax.all._

import kots.data.Database
import kots.oauth2.core.ClientId
import kots.oauth2.store.ClientErasure

/** Erases a client in one transaction of the database the stores share. */
final class SqlClientErasure[F[_]: MonadCancelThrow] private (database: Database[F])
    extends ClientErasure[F] {

  def erase(clientId: ClientId): F[Unit] = database.transaction.use { transaction =>
    ClientRows.revokeGrants(transaction, clientId) *>
      ClientRows.removeTokens(transaction, clientId) *>
      ClientRows.removeCodes(transaction, clientId) *>
      ClientRows.removeDevices(transaction, clientId) *>
      ClientRows.removeConsents(transaction, clientId) *>
      ClientRows.removeClient(transaction, clientId)
  }
}

object SqlClientErasure {

  def create[F[_]: MonadCancelThrow](database: Database[F]): Either[String, F[SqlClientErasure[F]]] =
    Schema.applied(database, new SqlClientErasure(database))
}
