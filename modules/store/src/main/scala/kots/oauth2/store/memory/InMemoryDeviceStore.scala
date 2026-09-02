package kots.oauth2.store.memory

import cats.Monad
import cats.effect.kernel.Ref
import cats.syntax.flatMap._
import cats.syntax.functor._

import kots.oauth2.core.ClientId
import kots.oauth2.core.Clock
import kots.oauth2.core.DeviceCode
import kots.oauth2.core.Subject
import kots.oauth2.core.UserCode
import kots.oauth2.store.DeviceRecord
import kots.oauth2.store.DeviceStore

final class InMemoryDeviceStore[F[_]: Monad] private (
    state: Ref[F, Map[DeviceCode, DeviceRecord]],
    clock: Clock[F]
) extends DeviceStore[F] {

  def save(record: DeviceRecord): F[Boolean] =
    clock.instant.flatMap(now =>
      state.modify { devices =>
        val taken = devices.values.exists(other =>
          other.deviceCode != record.deviceCode && other.userCode == record.userCode && !other.isExpired(now)
        )
        if (taken) (devices, false) else (devices.updated(record.deviceCode, record), true)
      }
    )

  def removeClient(clientId: ClientId): F[Unit] =
    state.update(_.filterNot { case (_, record) => record.clientId == clientId })

  def pending(userCode: UserCode): F[Option[DeviceRecord]] =
    clock.instant.flatMap(now =>
      state.get.map(
        _.values.find(record => record.userCode == userCode && !record.decided && !record.isExpired(now))
      )
    )

  def approve(userCode: UserCode, subject: Subject): F[Boolean] =
    decide(userCode, record => record.copy(subject = Some(subject)))

  def deny(userCode: UserCode): F[Boolean] =
    decide(userCode, record => record.copy(denied = true))

  def poll(deviceCode: DeviceCode): F[Option[DeviceRecord]] =
    clock.instant.flatMap { now =>
      state.modify { devices =>
        devices.get(deviceCode) match {
          case Some(record) =>
            (devices.updated(deviceCode, record.copy(lastPolledAt = Some(now))), Some(record))
          case None => (devices, None)
        }
      }
    }

  def consume(deviceCode: DeviceCode): F[Option[DeviceRecord]] =
    clock.instant.flatMap { now =>
      state.modify { devices =>
        devices.get(deviceCode) match {
          case Some(record) if !record.isExpired(now) => (devices - deviceCode, Some(record))
          case Some(_)                                => (devices - deviceCode, None)
          case None                                   => (devices, None)
        }
      }
    }

  def sweep: F[Int] =
    clock.instant.flatMap { now =>
      state.modify { devices =>
        val (dead, live) = devices.partition { case (_, record) => record.isExpired(now) }
        (live, dead.size)
      }
    }

  private def decide(userCode: UserCode, transition: DeviceRecord => DeviceRecord): F[Boolean] =
    clock.instant.flatMap { now =>
      state.modify { devices =>
        devices.collectFirst {
          case (code, record) if record.userCode == userCode && !record.decided && !record.isExpired(now) =>
            (code, record)
        } match {
          case Some((code, record)) => (devices.updated(code, transition(record)), true)
          case None                 => (devices, false)
        }
      }
    }
}

object InMemoryDeviceStore {

  def create[F[_]: cats.effect.Sync](clock: Clock[F]): F[InMemoryDeviceStore[F]] =
    Ref.of[F, Map[DeviceCode, DeviceRecord]](Map.empty).map(state => new InMemoryDeviceStore(state, clock))
}
