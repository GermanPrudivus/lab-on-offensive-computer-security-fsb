import 'dart:convert';

import 'package:solana/encoder.dart';
import 'package:solana/solana.dart';

/// Sign the API-provided legacy message with the sender key and return the
/// signed transaction base64 for `/api/v1/tx/broadcast`.
///
/// The lab wallet intentionally signs the exact API-built message without
/// decoding/verifying its destination — that is the signing-interface weakness.
Future<String> signPreparedMessage(
  String messageBase64,
  Ed25519HDKeyPair sender,
) async {
  final messageBytes = base64Decode(messageBase64);
  final compiled = CompiledMessage(ByteArray(messageBytes));
  final signature = await sender.sign(compiled.toByteArray());
  final signed = SignedTx(signatures: [signature], compiledMessage: compiled);
  return signed.encode();
}
