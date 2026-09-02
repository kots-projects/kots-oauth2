package kots.oauth2.store

import java.time.Instant

import kots.oauth2.core.ClientId
import kots.oauth2.core.DeviceCode
import kots.oauth2.core.ResourceIndicator
import kots.oauth2.core.Scopes
import kots.oauth2.core.Subject
import kots.oauth2.core.UserCode

final case class DeviceRecord(
    deviceCode: DeviceCode,
    userCode: UserCode,
    clientId: ClientId,
    scopes: Scopes,
    expiresAt: Instant,
    subject: Option[Subject],
    denied: Boolean,
    lastPolledAt: Option[Instant],
    resource: Option[ResourceIndicator] = None
) {

  def isExpired(now: Instant): Boolean = !now.isBefore(expiresAt)

  def decided: Boolean = denied || subject.isDefined
}

trait DeviceStore[F[_]] {

  def save(record: DeviceRecord): F[Boolean]

  def pending(userCode: UserCode): F[Option[DeviceRecord]]

  def approve(userCode: UserCode, subject: Subject): F[Boolean]

  def deny(userCode: UserCode): F[Boolean]

  def poll(deviceCode: DeviceCode): F[Option[DeviceRecord]]

  def consume(deviceCode: DeviceCode): F[Option[DeviceRecord]]

  def removeClient(clientId: ClientId): F[Unit]

  def sweep: F[Int]
}
