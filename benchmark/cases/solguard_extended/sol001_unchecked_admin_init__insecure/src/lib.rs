use anchor_lang::prelude::*;

declare_id!("SoLGuardBench001A1111111111111111111111111");

#[program]
pub mod admin_init_insecure {
    use super::*;

    pub fn set_fee_bps(ctx: Context<SetFeeBps>, fee_bps: u16) -> Result<()> {
        ctx.accounts.config.fee_bps = fee_bps;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SetFeeBps<'info> {
    #[account(mut, has_one = admin)]
    pub config: Account<'info, ProtocolConfig>,
    /// CHECK: mutable admin key without Signer enforcement allows any caller to pass admin pubkey
    #[account(mut)]
    pub admin: UncheckedAccount<'info>,
}

#[account]
pub struct ProtocolConfig {
    pub admin: Pubkey,
    pub fee_bps: u16,
}
