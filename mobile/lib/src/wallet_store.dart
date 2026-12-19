import 'dart:convert';

import 'package:shared_preferences/shared_preferences.dart';
import 'package:solana/solana.dart';

const _senderKey = 'solana_wallet_lab.sender';
const _receiverKey = 'solana_wallet_lab.receiver';

class LabWallets {
  LabWallets({required this.sender, required this.receiver});
  final Ed25519HDKeyPair sender;
  final Ed25519HDKeyPair receiver;
}

Future<Ed25519HDKeyPair> _loadOrCreate(String storageKey) async {
  final prefs = await SharedPreferences.getInstance();
  final stored = prefs.getString(storageKey);
  if (stored != null && stored.isNotEmpty) {
    try {
      return await Ed25519HDKeyPair.fromPrivateKeyBytes(
        privateKey: base64Decode(stored),
      );
    } catch (_) {
      await prefs.remove(storageKey);
    }
  }
  final keypair = await Ed25519HDKeyPair.random();
  final data = await keypair.extract();
  await prefs.setString(storageKey, base64Encode(data.bytes));
  return keypair;
}

Future<LabWallets> loadOrCreateWallets() async {
  final sender = await _loadOrCreate(_senderKey);
  final receiver = await _loadOrCreate(_receiverKey);
  return LabWallets(sender: sender, receiver: receiver);
}

Future<LabWallets> resetWallets() async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.remove(_senderKey);
  await prefs.remove(_receiverKey);
  return loadOrCreateWallets();
}
