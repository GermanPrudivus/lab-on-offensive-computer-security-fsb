import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:solana_wallet_lab/src/wallet_store.dart';

void main() {
  test('generates and persists sender/receiver keypairs', () async {
    SharedPreferences.setMockInitialValues({});
    final first = await loadOrCreateWallets();
    final second = await loadOrCreateWallets();
    final sender = first.sender.publicKey.toBase58();
    final receiver = first.receiver.publicKey.toBase58();
    expect(second.sender.publicKey.toBase58(), sender);
    expect(second.receiver.publicKey.toBase58(), receiver);
    expect(sender, isNot(receiver));

    final reset = await resetWallets();
    expect(reset.sender.publicKey.toBase58(), isNot(sender));
    expect(reset.receiver.publicKey.toBase58(), isNot(receiver));
  });
}
