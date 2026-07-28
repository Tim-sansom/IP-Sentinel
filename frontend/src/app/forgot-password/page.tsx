'use client';

import { useState } from 'react';
import { toast } from 'sonner';

export default function ForgotPasswordPage() {
  const [username, setUsername] = useState('');
  const [token, setToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [step, setStep] = useState(1);
  const [loading, setLoading] = useState(false);

  const handleRequestToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    const res = await fetch('/api/forgot-password', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username })
    });
    const data = await res.json();
    if (data.reset_token) {
      setToken(data.reset_token);
      setStep(2);
      toast.success('Token generated! (In production, this would be emailed)');
    } else {
      toast.success('If the username exists, a reset token has been generated.');
    }
    setLoading(false);
  };

  const handleReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    const res = await fetch('/api/reset-password', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, reset_token: token, new_password: newPassword })
    });
    if (res.ok) {
      toast.success('Password reset successfully!');
      setStep(3);
    } else {
      const data = await res.json();
      toast.error(data.detail || 'Reset failed');
    }
    setLoading(false);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-gray-50 dark:bg-slate-950 p-4">
      <div className="max-w-md w-full bg-white dark:bg-slate-900 p-8 rounded-xl shadow-lg border border-gray-200 dark:border-slate-800">
        <h2 className="text-2xl font-bold text-center text-blue-600 dark:text-blue-400 mb-6">Reset Password</h2>
        
        {step === 1 && (
          <form onSubmit={handleRequestToken} className="space-y-4">
            <input type="text" placeholder="Username" value={username} onChange={(e) => setUsername(e.target.value)} required className="w-full px-3 py-2 bg-gray-100 dark:bg-slate-800 rounded border border-gray-300 dark:border-slate-700" />
            <button type="submit" disabled={loading} className="w-full py-2 bg-blue-600 text-white rounded hover:bg-blue-700">{loading ? 'Processing...' : 'Get Reset Token'}</button>
          </form>
        )}

        {step === 2 && (
          <form onSubmit={handleReset} className="space-y-4">
            <div className="p-3 bg-yellow-100 dark:bg-yellow-900/30 text-yellow-800 dark:text-yellow-200 rounded text-sm break-all">
              Your Token: <strong>{token}</strong>
            </div>
            <input type="password" placeholder="New Password (min 8 chars)" value={newPassword} onChange={(e) => setNewPassword(e.target.value)} required className="w-full px-3 py-2 bg-gray-100 dark:bg-slate-800 rounded border border-gray-300 dark:border-slate-700" />
            <button type="submit" disabled={loading} className="w-full py-2 bg-blue-600 text-white rounded hover:bg-blue-700">{loading ? 'Resetting...' : 'Reset Password'}</button>
          </form>
        )}

        {step === 3 && (
          <div className="text-center space-y-4">
            <p className="text-green-600 font-semibold">Password reset successful!</p>
            <a href="/login" className="text-blue-600 hover:underline">Return to Login</a>
          </div>
        )}
      </div>
    </div>
  );
}
