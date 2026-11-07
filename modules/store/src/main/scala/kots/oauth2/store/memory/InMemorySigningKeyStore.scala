package kots.oauth2.store.memory

import java.time.Instant

import cats.Monad
import cats.effect.kernel.Ref
import cats.syntax.flatMap._
import cats.syntax.functor._

import kots.oauth2.core.Clock
import kots.oauth2.core.KeyId
import kots.oauth2.jose.Jwks
import kots.oauth2.jose.SigningKey
import kots.oauth2.jose.SigningPair
import kots.oauth2.store.SigningKeyStore

final class InMemorySigningKeyStore[F[_]: Monad] private (
    state: Ref[F, Vector[InMemorySigningKeyStore.Entry]],
    clock: Clock[F]
) extends SigningKeyStore[F] {

  import InMemorySigningKeyStore.Entry

  def add(pair: SigningPair): F[Unit] =
    state.update(entries => entries.filterNot(_.pair.signing.kid == pair.signing.kid) :+ Entry(pair, None))

  def current: F[Option[SigningKey]] =
    state.get.map(_.reverse.collectFirst { case Entry(pair, None) => pair.signing })

  def retire(kid: KeyId, until: Instant): F[Unit] =
    state.update(
      _.map(entry => if (entry.pair.signing.kid == kid) entry.copy(until = Some(until)) else entry)
    )

  def rotate(next: SigningPair, until: Instant): F[Option[KeyId]] =
    state.modify { entries =>
      val previous = entries.reverse.collectFirst { case Entry(pair, None) => pair.signing.kid }
      val retired = entries.map(entry =>
        if (entry.until.isEmpty && previous.contains(entry.pair.signing.kid)) entry.copy(until = Some(until))
        else entry
      )
      (
        retired.filterNot(_.pair.signing.kid == next.signing.kid) :+ Entry(next, None),
        previous.filterNot(_ == next.signing.kid)
      )
    }

  def jwks: F[Jwks] =
    clock.instant.flatMap(now =>
      state.get.map(entries => Jwks(entries.filter(_.live(now)).map(_.pair.published).toList))
    )

  def sweep: F[Int] =
    clock.instant.flatMap(now =>
      state.modify { entries =>
        val (kept, dropped) = entries.partition(_.live(now))
        (kept, dropped.size)
      }
    )
}

object InMemorySigningKeyStore {

  private[memory] final case class Entry(pair: SigningPair, until: Option[Instant]) {
    def live(now: Instant): Boolean = until.forall(now.isBefore)
  }

  def create[F[_]: cats.effect.Sync](clock: Clock[F]): F[InMemorySigningKeyStore[F]] =
    Ref.of[F, Vector[Entry]](Vector.empty).map(new InMemorySigningKeyStore(_, clock))
}
