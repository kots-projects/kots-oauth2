package kots.oauth2.store

import java.time.Instant

import cats.Applicative

import kots.oauth2.core.KeyId
import kots.oauth2.jose.Jwks
import kots.oauth2.jose.SigningKey
import kots.oauth2.jose.SigningPair

/** Seals the private key bytes at rest; a seam for a secrets provider. */
trait KeySeal[F[_]] {
  def seal(plain: Array[Byte]): F[Array[Byte]]

  def open(stored: Array[Byte]): F[Array[Byte]]
}

object KeySeal {

  def plain[F[_]: Applicative]: KeySeal[F] = new KeySeal[F] {
    def seal(plain: Array[Byte]): F[Array[Byte]] = Applicative[F].pure(plain)

    def open(stored: Array[Byte]): F[Array[Byte]] = Applicative[F].pure(stored)
  }
}

trait SigningKeyStore[F[_]] {

  /** Holds the pair as the current key; a known identifier is replaced. */
  def add(pair: SigningPair): F[Unit]

  def current: F[Option[SigningKey]]

  /** Retires the key; it stays published until the moment given. */
  def retire(kid: KeyId, until: Instant): F[Unit]

  /** Retires the current key until the moment and makes the pair current. */
  def rotate(next: SigningPair, until: Instant): F[Option[KeyId]]

  /** The public keys of the current key and of the retired ones not expired. */
  def jwks: F[Jwks]

  /** Removes the retired keys that expired. */
  def sweep: F[Int]
}
