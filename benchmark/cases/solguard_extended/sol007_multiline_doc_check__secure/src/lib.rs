use anchor_lang::prelude::*;

declare_id!("SoLGuardBench007B1111111111111111111111111");

#[program]
pub mod multiline_check_secure {
    use super::*;

    pub fn settle_recipient(ctx: Context<SettleRecipient>) -> Result<()> {
        msg!("recipient={}", ctx.accounts.recipient_wallet.key());
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SettleRecipient<'info> {
    pub authority: Signer<'info>,
    pub request: Account<'info, RedeemRequest>,
    /// CHECK:
    /// recipient wallet pubkey is pinned via address = request.recipient
    #[account(
        mut,
        address = request.recipient
    )]
    pub recipient_wallet: AccountInfo<'info>,
}

#[account]
pub struct RedeemRequest {
    pub recipient: Pubkey,
}
