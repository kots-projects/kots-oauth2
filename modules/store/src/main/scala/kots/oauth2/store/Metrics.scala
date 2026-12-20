package kots.oauth2.store

import cats.Applicative

/** One answered request: its endpoint template, status, error code, latency. */
final case class Observation(path: String, status: Int, error: Option[String], nanos: Long)

trait Metrics[F[_]] {

  def observed(observation: Observation): F[Unit]
}

object Metrics {

  def noop[F[_]: Applicative]: Metrics[F] =
    new Metrics[F] {
      def observed(observation: Observation): F[Unit] = Applicative[F].unit
    }
}
