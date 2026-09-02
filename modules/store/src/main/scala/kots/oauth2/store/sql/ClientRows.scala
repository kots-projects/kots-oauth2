package kots.oauth2.store.sql

import cats.Monad
import cats.syntax.all._

import kots.data.Fragment
import kots.data.Session
import kots.oauth2.core.ClientId
import kots.oauth2.store.sql.Sql._

private[sql] object ClientRows {

  private def owner(clientId: ClientId): Fragment = param(clientId.value)

  def revokeGrants[F[_]: Monad](session: Session[F], clientId: ClientId): F[Unit] =
    session.execute(sql"UPDATE grants SET revoked = TRUE WHERE client_id = ${owner(clientId)}").void

  def removeTokens[F[_]: Monad](session: Session[F], clientId: ClientId): F[Unit] =
    session.execute(
      sql"DELETE FROM token_details WHERE access_hash IN (SELECT access_hash FROM tokens WHERE client_id = ${owner(clientId)})"
    ) *> session.execute(
      sql"DELETE FROM retired_tokens WHERE grant_id IN (SELECT grant_id FROM tokens WHERE client_id = ${owner(clientId)}) OR grant_id IN (SELECT grant_id FROM grants WHERE client_id = ${owner(clientId)})"
    ) *> session.execute(sql"DELETE FROM tokens WHERE client_id = ${owner(clientId)}").void

  def removeCodes[F[_]: Monad](session: Session[F], clientId: ClientId): F[Unit] =
    session.execute(
      sql"DELETE FROM code_details WHERE code IN (SELECT code FROM codes WHERE client_id = ${owner(clientId)})"
    ) *> session.execute(
      sql"DELETE FROM redeemed_codes WHERE grant_id IN (SELECT grant_id FROM grants WHERE client_id = ${owner(clientId)})"
    ) *> session.execute(sql"DELETE FROM codes WHERE client_id = ${owner(clientId)}").void

  def removeDevices[F[_]: Monad](session: Session[F], clientId: ClientId): F[Unit] =
    session.execute(sql"DELETE FROM devices WHERE client_id = ${owner(clientId)}").void

  def removeConsents[F[_]: Monad](session: Session[F], clientId: ClientId): F[Unit] =
    session.execute(sql"DELETE FROM consents WHERE client_id = ${owner(clientId)}").void

  def removeClient[F[_]: Monad](session: Session[F], clientId: ClientId): F[Unit] =
    session.execute(sql"DELETE FROM client_keys WHERE client_id = ${owner(clientId)}") *>
      session.execute(sql"DELETE FROM clients WHERE client_id = ${owner(clientId)}").void
}
