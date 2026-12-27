import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:solana_wallet_lab/main.dart';

void main() {
  testWidgets('shows the two lab wallets and API URL field', (tester) async {
    SharedPreferences.setMockInitialValues({});
    await tester.pumpWidget(const LabApp());
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('Solana Wallet Lab'), findsOneWidget);
    expect(find.text('Sender (victim)'), findsOneWidget);
    expect(find.text('Receiver'), findsOneWidget);
    expect(find.text('Simulated API'), findsOneWidget);
    await tester.drag(find.byType(ListView), const Offset(0, -600));
    await tester.pump();
    expect(find.text('Send via simulated API'), findsOneWidget);
  });
}
