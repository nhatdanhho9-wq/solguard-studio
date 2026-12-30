use anchor_lang::prelude::*;

declare_id!("SoLGuardBench002E1111111111111111111111111");

#[program]
pub mod config_update_insecure {
    use super::*;

    pub fn set_treasury(ctx: Context<SetTreasury>, new_treasury: Pubkey) -> Result<()> {
        ctx.accounts.config.treasury = new_treasury;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct SetTreasury<'info> {
    #[account(mut)]
    pub config: Account<'info, GlobalConfig>,
    pub caller: Signer<'info>,
}

#[account]
pub struct GlobalConfig {
    pub admin: Pubkey,
    pub treasury: Pubkey,
}
